//! The verified install pipeline (REQ-VERIFY-001, REQ-ROLLBACK-001).
//!
//! Order is the security argument, so it is fixed here and tested:
//!
//! 1. fetch manifest bytes (by pin digest if pinned, else by name)
//! 2. **verify the manifest signature** against the trust root
//! 3. parse strictly; cross-check layer name, channel, pinned digest
//! 4. anti-rollback check against the per-line high-water mark
//! 5. fetch each blob; **verify each digest** against the signed manifest
//! 6. lay down in the core
//! 7. only now advance the high-water mark
//!
//! Nothing a source returns reaches the core unverified, and a failed
//! install leaves both the core and the high-water marks untouched. The
//! kill-criterion (REQ-VERIFY-001): running the same bytes through two
//! different sources yields identical verdicts — a source that could
//! influence acceptance has joined the trusted base, and the design is broken.

use crate::layer::LayerId;
use crate::manifest::{LayerManifest, ManifestError};
use crate::pin::Pin;
use crate::rollback::{HighWaterMarks, RollbackError, RollbackVerdict};
use crate::source::{LayerRef, LayerSource, SourceError};
use crate::store::{Store, StoreError, manifest_digest};

/// Signature verification over fetched manifest bytes, against the
/// PulseEngine trust root. Returns the *authenticated payload* (the layer
/// manifest itself) — for DSSE-enveloped transport the fetched bytes and the
/// trusted bytes differ, and everything downstream must use only the latter.
/// Implementations carry the trust root; callers cannot relax it per-source —
/// the pipeline takes exactly one verifier for all sources.
pub trait ManifestVerifier {
    fn verify(&self, fetched_bytes: &[u8]) -> Result<Vec<u8>, VerifyError>;

    /// The trust this verifier judges by, when it has one to name. A signed
    /// document OTHER than the layer (the line-status digest consent rests on,
    /// REQ-ROLLBACK-002) is verified against this same trust and no other, each
    /// under the role its payload type belongs to (REQ-KEYROLES-001).
    /// `None` means "cannot say", which consumers must read as "cannot verify".
    fn trust(&self) -> Option<&crate::keyroles::RealmTrust> {
        None
    }
}

#[derive(Debug, thiserror::Error)]
#[error("manifest signature verification failed: {0}")]
pub struct VerifyError(pub String);

/// Why the omission check could not run against a MIRROR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OmissionSkipped {
    /// The mirror carries no line index at all.
    NoIndex,
    /// The mirror carries an index but cannot enumerate the layers it serves
    /// (a directory or OCI layout), so the index has nothing to be compared
    /// with.
    CannotEnumerate,
}

/// A successful install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOutcome {
    pub digest: String,
    pub layer: LayerId,
    pub counter: u64,
    /// `Some(age_days)` when the accepted layer is older than the staleness
    /// threshold — surfaced, never fatal.
    pub staleness_days: Option<i64>,
    /// The greatest counter the realm's signed index asserts for this line
    /// (REQ-INDEXAUTH-001 clause 4). Reported, NOT enforced: the high-water
    /// mark records what this machine has accepted, and raising it to what
    /// merely EXISTS would refuse a deliberately-pinned older layer the moment
    /// a newer one is published — an availability failure wearing a security
    /// control's clothes, in the one tool whose purpose is frozen toolchains.
    pub index_high_water: Option<u64>,
    /// How many attestations travelled with the layer and were persisted into
    /// its root (REQ-ATTEST-002). Unverified at this point, by design — see
    /// `attestcarry::carry_from_source`; `varve verify` is what checks them.
    pub attestations_carried: usize,
    /// Why carriage was incomplete, when it was. REPORTED, never fatal: a
    /// mirror that dropped an attestation blob must not be able to make a
    /// correctly-signed layer uninstallable, but the loss must not be silent
    /// either — silence is the exact bandersnatch/Verdaccio failure this
    /// requirement exists to surface.
    pub attestation_note: Option<String>,
    /// The source was a MIRROR and carried no line index, so the omission
    /// check (a layer the signed index names but the source hides) could not
    /// run against it. Reported, never silent: the install proceeds only
    /// because this machine has local history bounding what a mirror says.
    pub omission_check_skipped: Option<OmissionSkipped>,
    /// Set when this install went ahead of the machine's anti-rollback
    /// high-water mark on the strength of a digest in the project's pin
    /// (REQ-ROLLBACK-002). Carries what the caller must say out loud.
    pub digest_consent: Option<DigestConsent>,
    /// The platform these payloads were selected for.
    pub platform: String,
    /// Names the manifest carries for OTHER platforms but not for `platform`,
    /// sorted (REQ-PLATFORM-001). The install succeeds — other entries
    /// matched — but these tools will not be available, and saying so at
    /// install time beats a puzzling refusal at first use (an Intel Mac after
    /// PulseEngine stopped building x86_64-apple-darwin, 2026-11-20).
    pub platform_gaps: Vec<String>,
}

/// An install that was below the machine's mark and accepted anyway because the
/// pin names the layer by digest and the line's signed line-status supports it
/// (REQ-ROLLBACK-002).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestConsent {
    pub line: String,
    pub digest: String,
    pub presented: u64,
    pub high_water: u64,
}

impl DigestConsent {
    /// The one line the install prints: pinned digest, the machine's higher
    /// counter, and why that was not a refusal.
    pub fn note(&self) -> String {
        format!(
            "  note: installed past this machine's anti-rollback mark: the pin selects {} by \
             digest (counter {}), this machine has seen counter {} on line {}, and the line's \
             signed line-status reports it supported and not yanked. The mark is unchanged.",
            self.digest, self.presented, self.high_water, self.line
        )
    }
}

#[derive(Debug, thiserror::Error)]
pub enum InstallError {
    #[error(transparent)]
    Index(#[from] crate::lineindex::IndexError),
    #[error(transparent)]
    Source(#[from] SourceError),
    #[error(transparent)]
    Verify(#[from] VerifyError),
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    #[error(
        "source returned manifest {got} where the pin demands {pinned} — refusing (the digest is the artifact)"
    )]
    DigestMismatch { pinned: String, got: String },
    #[error("layer {digest} is refused: {why}")]
    Refused { digest: String, why: String },
    #[error("manifest is for layer {got}, the pin names {pinned} — refusing")]
    LayerMismatch { pinned: String, got: String },
    #[error("manifest is on channel '{got}', the pin selects '{pinned}' — refusing")]
    ChannelMismatch { pinned: String, got: String },
    #[error(
        "rollback refused: layer presents counter {presented} but the {line} line's high-water mark is {high_water} — a stale, validly-signed layer cannot be passed off as current"
    )]
    Rollback {
        line: String,
        presented: u64,
        high_water: u64,
    },
    #[error(
        "rollback refused: layer presents counter {presented} but the {line} line's high-water \
         mark is {high_water}. The pin selects it by digest, which would be consent — but digest \
         consent needs a verifiable line-status that reports the layer supported and not \
         yanked, and {why}"
    )]
    RollbackConsentRefused {
        line: String,
        presented: u64,
        high_water: u64,
        why: String,
    },
    #[error(
        "first contact with line {line} needs the realm's primary: a mirror cannot prove it is \
         current, and this machine has no history (no high-water mark, no cached line-status) to \
         bound it"
    )]
    FirstContactNeedsPrimary { line: String },
    #[error(
        "first contact with line {line}'s index needs the realm's primary: this machine has no \
         cached line index for it, so nothing bounds what a mirror says is newest"
    )]
    IndexFirstContactNeedsPrimary { line: String },
    #[error(
        "an install by digest from a mirror must know the layer's line before the mirror is \
         contacted, and it cannot: {why}. Take it from the realm's primary"
    )]
    LineUnknownForMirror { why: String },
    #[error(
        "layer on line {line} presents counter {presented}, below the floor of {floor} this \
         realm signs for the line — refusing.\n\n\
         This machine has no high-water mark for {line} (it has never installed from it, or its \
         marks were reset), so it has no installed history to compare against. That is the one \
         moment anti-rollback protects nobody, and the moment it is worth \
         attacking: a fresh checkout, a new CI runner, a new laptop are all first contacts. The \
         realm states a floor in its signed line-status, served or cached by an earlier install, \
         so a consumer with no mark still has one.\n\n\
         Either the pin names a layer the realm has withdrawn from first-contact use, or \
         something served an old signed layer to a new machine. Both are worth knowing before \
         installing."
    )]
    BelowFloor {
        line: String,
        presented: u64,
        floor: u64,
    },
    #[error("blob {digest} fetched for tool '{tool}' does not match its signed digest — refusing")]
    BlobDigestMismatch { tool: String, digest: String },
    #[error("manifest entry {digest} is missing the eu.pulseengine.tool annotation")]
    UnnamedEntry { digest: String },
    #[error(
        "layer {layer} carries no entry for platform {platform} — refusing to install a \
         wrong-architecture toolchain; use --platform only if you know why"
    )]
    NoPlatformEntry { layer: String, platform: String },
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    State(#[from] RollbackError),
}

impl InstallError {
    /// May ANOTHER source of the same realm be asked after this failure?
    /// (REQ-MIRROR-002 clause 2.)
    ///
    /// Only when this source's BYTES are the problem: unavailable, not
    /// authentic, malformed, or substituted. A verified verdict about genuine
    /// bytes (rollback, floor, no platform entry) or a local failure is
    /// TERMINAL: asking a lagging mirror afterwards would hand the same
    /// machine a second chance against a lower bar, and failover itself would
    /// become the freeze/rollback attack.
    ///
    /// An exhaustive `match` with no `_` arm, so a new variant cannot be added
    /// without deciding which side of that line it is on.
    pub fn fails_over(&self) -> bool {
        match self {
            InstallError::Index(e) => e.fails_over(),
            InstallError::Source(_)
            | InstallError::Verify(_)
            | InstallError::Manifest(_)
            | InstallError::DigestMismatch { .. }
            | InstallError::LayerMismatch { .. }
            | InstallError::BlobDigestMismatch { .. } => true,
            InstallError::Rollback { .. }
            | InstallError::RollbackConsentRefused { .. }
            | InstallError::BelowFloor { .. }
            | InstallError::FirstContactNeedsPrimary { .. }
            | InstallError::IndexFirstContactNeedsPrimary { .. }
            | InstallError::LineUnknownForMirror { .. }
            | InstallError::ChannelMismatch { .. }
            | InstallError::Refused { .. }
            | InstallError::NoPlatformEntry { .. }
            | InstallError::UnnamedEntry { .. }
            | InstallError::Store(_)
            | InstallError::State(_) => false,
        }
    }
}

/// Policy inputs the caller supplies; time is data, not something the
/// pipeline samples.
pub struct InstallPolicy<'a> {
    /// RFC 3339 "now" for the staleness verdict.
    pub now: &'a str,
    pub staleness_threshold_days: u32,
    /// Target platform (a triple) entries must match. Entries without a
    /// platform annotation are platform-independent (REQ-PLATFORM-001).
    pub platform: &'a str,
    /// The realm's line-index obligation (REQ-INDEXAUTH-001). `None` where the
    /// pin names no realm — there is then no root that could have signed an
    /// index, so there is nothing to check.
    pub index: Option<crate::lineindex::IndexPolicy<'a>>,
}

/// Install a layer named only by the digest of its signed manifest — what an
/// `[[include]]` names (REQ-COMPOSEINSTALL-001).
///
/// A composition names the layers it needs by digest, and until v0.38.0 varve
/// declined to FETCH them: an operator installing a four-layer composition from
/// one registry had to create a pinned directory per layer and install each by
/// hand. The refusal bought nothing. A digest is fixed at signing, so whatever
/// arrives either hashes to it or is refused; declining to fetch bytes varve
/// can name exactly is friction wearing the clothes of caution.
///
/// What it does NOT do is pin: no varve.toml is written, because obtaining a
/// layer and choosing it are different acts, and a pin that appeared by itself
/// would be a decision nobody made.
///
/// Every check a direct install makes still runs — the realm's signed index,
/// anti-rollback, the platform filter — because this delegates to `install`
/// rather than reimplementing it. The cost is re-fetching one small manifest to
/// learn the layer id and channel the digest belongs to; the alternative was a
/// second copy of two hundred lines that decide whether bytes are acceptable,
/// and a second copy is how those two answers drift apart.
pub fn install_by_digest(
    digest: &str,
    source: &dyn LayerSource,
    verifier: &dyn ManifestVerifier,
    store: &Store,
    marks: &mut HighWaterMarks,
    policy: &InstallPolicy<'_>,
) -> Result<InstallOutcome, InstallError> {
    install_by_digest_from(
        digest,
        source,
        verifier,
        store,
        marks,
        policy,
        DigestRole::Primary,
    )
}

/// Which source an install-by-digest is reading from. A digest names no line,
/// so a MIRROR carries the line the caller expects (from the include that
/// named the digest) and the first-contact refusal is decided on it BEFORE the
/// mirror is asked anything.
#[derive(Debug, Clone)]
pub enum DigestRole<'a> {
    /// The realm's primary (or its only source).
    Primary,
    /// A mirror. `expected_line` is the line of the layer the digest should
    /// turn out to be, if the caller knows it. `Err(why)` says why the line
    /// cannot be known before fetching (the include names no layer, or names
    /// one that is not a valid layer id); a mirror is then refused, because no
    /// history can be shown for an unknown line.
    Mirror {
        expected_line: Result<&'a crate::layer::Line, String>,
    },
}

/// [`install_by_digest`] from a source that is, or is not, the realm's
/// PRIMARY. A non-primary source (a mirror, asked after the primary failed)
/// may not relax a protection: see [`install_from`].
pub fn install_by_digest_from(
    digest: &str,
    source: &dyn LayerSource,
    verifier: &dyn ManifestVerifier,
    store: &Store,
    marks: &mut HighWaterMarks,
    policy: &InstallPolicy<'_>,
    role: DigestRole<'_>,
) -> Result<InstallOutcome, InstallError> {
    install_by_digest_checked(
        digest,
        source,
        verifier,
        store,
        marks,
        policy,
        role,
        &|_: &LayerManifest| Ok(()),
    )
}

/// [`install_by_digest_from`], with `check` asked about the VERIFIED manifest
/// before anything is fetched beyond it, laid down, or marked
/// (REQ-OVERRIDE-001). An override refuses here what it can decide from the
/// signed manifest — another layer under the digest, another channel, no such
/// tool for this platform — so a refused override leaves the store and the
/// high-water mark exactly as they were.
#[allow(clippy::too_many_arguments)]
pub fn install_by_digest_checked(
    digest: &str,
    source: &dyn LayerSource,
    verifier: &dyn ManifestVerifier,
    store: &Store,
    marks: &mut HighWaterMarks,
    policy: &InstallPolicy<'_>,
    role: DigestRole<'_>,
    check: &dyn Fn(&LayerManifest) -> Result<(), String>,
) -> Result<InstallOutcome, InstallError> {
    // First contact is decided BEFORE a mirror is contacted: reading the
    // manifest here would otherwise be a fetch from a source that may not be
    // allowed to answer. The line comes from the caller (the include that
    // named this digest); `install_inner` re-checks it against the real
    // manifest's line afterwards.
    let source_is_primary = matches!(role, DigestRole::Primary);
    if let DigestRole::Mirror { expected_line } = &role {
        match expected_line {
            Err(why) => return Err(InstallError::LineUnknownForMirror { why: why.clone() }),
            Ok(line) if !has_local_history(line, store, verifier, marks) => {
                return Err(InstallError::FirstContactNeedsPrimary {
                    line: line.to_string(),
                });
            }
            Ok(_) => {}
        }
    }
    let fetched = source.fetch_manifest(&LayerRef::Digest(digest.to_string()))?;
    let bytes = verifier.verify(&fetched)?;
    // The digest FIRST: a source answering with another layer, however
    // validly signed, is a substitution — the source's fault, so a fail-over
    // `DigestMismatch` and the next source is asked. `check` judges only the
    // bytes the digest names, and must never blame the pin for a substitute.
    let got = manifest_digest(&bytes);
    if got != digest {
        return Err(InstallError::DigestMismatch {
            pinned: digest.to_string(),
            got,
        });
    }
    let manifest = LayerManifest::parse(&bytes)?;
    check(&manifest).map_err(|why| InstallError::Refused {
        digest: digest.to_string(),
        why,
    })?;
    let channel = match manifest.channel.as_str() {
        "qualified" => crate::pin::Channel::Qualified,
        "rolling" => crate::pin::Channel::Rolling,
        other => {
            return Err(InstallError::ChannelMismatch {
                pinned: "qualified|rolling".to_string(),
                got: other.to_string(),
            });
        }
    };
    let pin = Pin {
        realm: None,
        channel,
        layer: manifest.layer.clone(),
        digest: Some(digest.to_string()),
        tools: None,
        exports: Vec::new(),
        overrides: Vec::new(),
    };
    // The digest here comes from a composing layer, not from a project's pin,
    // so it is NOT consent to go below the mark (REQ-ROLLBACK-002 speaks of
    // the project's pin): a layer's include list is the signer's choice, and
    // what this machine accepts is still the machine's.
    install_inner(
        &pin,
        source,
        verifier,
        store,
        marks,
        policy,
        Via {
            digest_is_consent: false,
            source_is_primary,
        },
        // The envelope already fetched and checked: `install_inner` verifies
        // and lays down THESE bytes, and asks the source for no other.
        Some(fetched),
    )
}

/// Install the layer a project's pin selects. A pin that names the layer by
/// digest is consent to go below the machine's high-water mark when the line's
/// signed line-status supports the layer (REQ-ROLLBACK-002).
pub fn install(
    pin: &Pin,
    source: &dyn LayerSource,
    verifier: &dyn ManifestVerifier,
    store: &Store,
    marks: &mut HighWaterMarks,
    policy: &InstallPolicy<'_>,
) -> Result<InstallOutcome, InstallError> {
    install_from(pin, source, verifier, store, marks, policy, true)
}

/// [`install`] from a source that is, or is not, the realm's PRIMARY.
///
/// Once the primary has failed in an attempt, a MIRROR's answer may not RELAX
/// a protection: absence or an older document on a mirror is "unknown", not
/// "none". So from a non-primary source (a) digest CONSENT to go below the
/// mark is refused, because it lifts a protection and the mirror may be
/// lagging a yank, and (b) a FIRST CONTACT (no local history for the line: no
/// high-water mark and no cached line-status) is refused outright with
/// [`InstallError::FirstContactNeedsPrimary`], before anything is fetched,
/// because a mirror cannot prove it is current and nothing bounds it. With
/// history a mirror answers, bounded by the marks and the cached status.
pub fn install_from(
    pin: &Pin,
    source: &dyn LayerSource,
    verifier: &dyn ManifestVerifier,
    store: &Store,
    marks: &mut HighWaterMarks,
    policy: &InstallPolicy<'_>,
    source_is_primary: bool,
) -> Result<InstallOutcome, InstallError> {
    install_inner(
        pin,
        source,
        verifier,
        store,
        marks,
        policy,
        Via {
            digest_is_consent: true,
            source_is_primary,
        },
        None,
    )
}

/// How an install reached its source: whether a digest in the pin is consent
/// to go below the mark, and whether the source is the realm's primary.
#[derive(Clone, Copy)]
struct Via {
    digest_is_consent: bool,
    source_is_primary: bool,
}

/// Whether this machine has ANY record of `line`: a high-water mark, or a
/// cached line-status that verifies against the realm's root.
fn has_local_history(
    line: &crate::layer::Line,
    store: &Store,
    verifier: &dyn ManifestVerifier,
    marks: &HighWaterMarks,
) -> bool {
    marks.mark(line).is_some()
        || verifier.trust().is_some_and(|trust| {
            matches!(
                crate::linestatus::StatusCache::at_root(store.root()).load(line, trust),
                Ok(Some(_))
            )
        })
}

#[allow(clippy::too_many_arguments)]
fn install_inner(
    pin: &Pin,
    source: &dyn LayerSource,
    verifier: &dyn ManifestVerifier,
    store: &Store,
    marks: &mut HighWaterMarks,
    policy: &InstallPolicy<'_>,
    via: Via,
    prefetched: Option<Vec<u8>>,
) -> Result<InstallOutcome, InstallError> {
    let Via {
        digest_is_consent,
        source_is_primary,
    } = via;
    // 0. FIRST CONTACT is answered only by the realm's primary. With no local
    // history for the line (no high-water mark and no cached line-status) a
    // mirror's answer is bounded by nothing: a lagging mirror can serve a
    // genuine but OLD layer with a genuine but OLD status (no raised floor, a
    // pre-demotion channel, no omission check), and this machine has nothing to
    // notice that it is old. Asked before anything is fetched from it.
    //
    // WITH history a mirror's answer is accepted, bounded by the marks and the
    // cached status below as for any source. The residual is the documented
    // one: a machine that has installed before can be served a state no older
    // than it last recorded — including a pre-demotion manifest whose channel
    // still matches — but not a state older than that.
    if !source_is_primary && !has_local_history(pin.layer.line(), store, verifier, marks) {
        return Err(InstallError::FirstContactNeedsPrimary {
            line: pin.layer.line().to_string(),
        });
    }
    // 1. Fetch.
    let layer_ref = match &pin.digest {
        Some(digest) => LayerRef::Digest(digest.clone()),
        None => LayerRef::Name(pin.layer.clone()),
    };
    // An install by digest has already fetched (and checked) the manifest;
    // fetching again would let a source answer twice, and lay down bytes
    // other than the ones that were checked.
    let fetched = match prefetched {
        Some(bytes) => bytes,
        None => source.fetch_manifest(&layer_ref)?,
    };

    // 2. Signature first: nothing else is read from unverified bytes, and no
    // blob is fetched on the strength of an unverified manifest. Only the
    // authenticated payload the verifier returns is used from here on.
    let bytes = verifier.verify(&fetched)?;

    // 3. Strict parse + cross-checks against the pin.
    let manifest = LayerManifest::parse(&bytes)?;
    let digest = manifest_digest(&bytes);
    if let Some(pinned) = &pin.digest
        && &digest != pinned
    {
        return Err(InstallError::DigestMismatch {
            pinned: pinned.clone(),
            got: digest,
        });
    }
    if manifest.layer != pin.layer {
        return Err(InstallError::LayerMismatch {
            pinned: pin.layer.to_string(),
            got: manifest.layer.to_string(),
        });
    }
    let pinned_channel = match pin.channel {
        crate::pin::Channel::Qualified => "qualified",
        crate::pin::Channel::Rolling => "rolling",
    };
    if manifest.channel != pinned_channel {
        return Err(InstallError::ChannelMismatch {
            pinned: pinned_channel.to_string(),
            got: manifest.channel.clone(),
        });
    }

    // 3b. The realm's signed index (REQ-INDEXAUTH-001). Before anti-rollback,
    // because the index can RAISE the mark: a registry that hides the newest
    // layer must not lower the bar this install has to clear. Everything here
    // is verified against the realm's root — the source is the party being
    // constrained and is never asked whether its own listing is honest.
    let line = manifest.layer.line();
    let line_str = line.to_string();
    let index_cache = crate::lineindex::IndexCache::at_root(store.root());
    let mut index_high_water: Option<u64> = None;
    let mut omission_check_skipped: Option<OmissionSkipped> = None;
    // The verified index and the bytes it came from, held until the install
    // lands: a refused install must not leave a raised index behind, for the
    // same reason it must not burn the high-water mark.
    let mut accepted_index: Option<(crate::lineindex::LineIndex, Vec<u8>)> = None;
    if let Some(index_policy) = &policy.index {
        let envelope = source.fetch_line_index(&line_str)?;
        // What this source PROVED is a baseline for every later source in the
        // run, whatever happens to the rest of this attempt (varve#311): the
        // listing below or a blob later may fail and fail over, and a mirror
        // must not then pass against an older index than this one.
        if let Some(doc) = envelope
            .as_deref()
            .and_then(|b| crate::lineindex::proven_by(&line_str, b, index_policy.trust))
        {
            marks.carry_index(doc);
        }
        // A mirror with no index leaves the omission check unable to run: that
        // is UNKNOWN, not "nothing hidden", and it is reported (D4).
        let served = source.served_layers(&line_str)?;
        // ... and so is a mirror whose index cannot be compared with a listing
        // (it cannot enumerate what it serves): the check cannot run either.
        if !source_is_primary {
            omission_check_skipped = if envelope.is_none() {
                Some(OmissionSkipped::NoIndex)
            } else if served.is_none() {
                Some(OmissionSkipped::CannotEnumerate)
            } else {
                None
            };
        }
        // Clause 2 needs something to compare AGAINST, and it is the cache
        // that supplies it. Passing `None` here left the whole
        // presented-older-than-held rule unreachable from the pipeline: it
        // could only ever fire in a test that called `check` itself.
        let cached = crate::lineindex::higher_counter(
            index_cache.load(&line_str)?,
            marks.carried_index(&line_str),
        );
        let verified = crate::lineindex::check(
            &line_str,
            envelope.as_deref(),
            served.as_deref(),
            cached.as_ref(),
            index_policy,
        )?;
        index_high_water = verified.as_ref().and_then(|i| i.high_water());
        if let (Some(doc), Some(bytes)) = (verified, envelope) {
            accepted_index = Some((doc, bytes));
        }
    }

    // REQ-FIRSTCONTACT-001: the realm's signed floor for this line, for a
    // consumer that has no mark of its own.
    //
    // Read from the line-status document, which is already DSSE-signed by the
    // realm root and already distributed beside the layer — a floor is worth
    // nothing if whoever serves the bytes can choose it. Verified here against
    // the same root the index policy carries; a document that does not verify,
    // or that covers another line, yields NO floor rather than a trusted zero.
    //
    // Best-effort, and the residual is worth stating plainly: a source that
    // simply omits the line-status removes the floor, exactly as it could
    // before this existed. That is not a regression, and it is not full
    // protection either — closing it needs the realm to REQUIRE a status the
    // way `signed-index` requires an index, which is a realm-policy change and
    // not this requirement.
    //
    // With NO mark the floor is the one stated by the HIGHER-counter verified
    // status among the one this machine already CACHED, the one the source
    // serves, and the one an earlier source VERIFIED in this run (varve#311).
    // An OLDER status (a lower or absent `min_counter`), no status, or an
    // unverifiable one leaves the recorded floor in force: that is what bounds
    // a mirror's answer by what this machine has already recorded, primary or
    // not. A NEWER realm-signed status supersedes an older one and states its
    // own floor, which may be lower: that is intended, and a served status
    // always could do it.
    let mut first_contact_floor: Option<u64> = None;
    if marks.mark(line).is_none()
        && let Some(index_policy) = &policy.index
    {
        let cached = crate::linestatus::StatusCache::at_root(store.root())
            .load(line, index_policy.trust)
            .ok()
            .flatten()
            .filter(|doc| doc.line == line_str);
        let served = source
            .fetch_line_status(&layer_ref)?
            .and_then(|bytes| {
                crate::linestatus::LineStatus::verify_and_parse(&bytes, index_policy.trust).ok()
            })
            .filter(|doc| doc.line == line_str);
        // A status an earlier source proved in this run holds for this one,
        // though that source's attempt failed over after (varve#311).
        let carried = marks.carried_status(&line_str);
        if let Some(doc) = &served {
            marks.carry_status(doc.clone());
        }
        first_contact_floor = [cached, served, carried]
            .into_iter()
            .flatten()
            .max_by_key(|doc| doc.counter)
            .and_then(|doc| doc.min_counter);
    }

    // What a layer below its line's mark needs, whenever the mark is asked.
    //
    // REQ-ROLLBACK-002: a digest in the project's pin is a decision a reviewer
    // saw; resolution by name is the replay REQ-ROLLBACK-001 exists for. The
    // digest was already matched against the verified manifest in step 3.
    let consent_below = |line: String, presented: u64, high_water: u64| {
        let digest = match &pin.digest {
            Some(digest) if digest_is_consent => digest.clone(),
            _ => {
                return Err(InstallError::Rollback {
                    line,
                    presented,
                    high_water,
                });
            }
        };
        let why = if source_is_primary {
            consent_why_not(
                &manifest,
                &layer_ref,
                source,
                store.root(),
                verifier,
                policy.now,
            )
        } else {
            // Consent LIFTS the mark. A mirror asked after the primary failed
            // may be lagging a yank, so it cannot grant it.
            Some(
                "digest consent is only taken from the realm's primary source, and this one is \
                 a mirror (a mirror may be lagging a yank the primary has made)"
                    .to_string(),
            )
        };
        match why {
            None => Ok(DigestConsent {
                line,
                digest,
                presented,
                high_water,
            }),
            Some(why) => Err(InstallError::RollbackConsentRefused {
                line,
                presented,
                high_water,
                why,
            }),
        }
    };

    // 4. Anti-rollback, before any blob moves.
    let mut digest_consent: Option<DigestConsent> = None;
    match marks.check_with_floor(&manifest, first_contact_floor) {
        RollbackVerdict::Rollback {
            line,
            presented,
            high_water,
        } => digest_consent = Some(consent_below(line, presented, high_water)?),
        RollbackVerdict::BelowFloor {
            line,
            presented,
            floor,
        } => {
            return Err(InstallError::BelowFloor {
                line,
                presented,
                floor,
            });
        }
        RollbackVerdict::Accept => {}
    }
    // Asked again later (REQ-INSTALLVERIFY-001): another install may have moved
    // the mark past this layer, and then it needs the same consent.
    let still_accepted = |marks: &HighWaterMarks, consent: &mut Option<DigestConsent>| {
        if let RollbackVerdict::Rollback {
            line,
            presented,
            high_water,
        } = marks.check(&manifest)
            && consent.is_none()
        {
            *consent = Some(consent_below(line, presented, high_water)?);
        }
        Ok::<(), InstallError>(())
    };

    // 5. Fetch blobs; each is accepted only if it matches its signed digest.
    // Platform filtering happens BEFORE any fetch: a foreign entry's blob
    // never even leaves the source (REQ-PLATFORM-001).
    // Name, version and dispatchability travel with the bytes: a payload that
    // is not dispatched by name is laid down under its version too, so two
    // versions of one crate cannot overwrite each other (REQ-STORE-002).
    struct Fetched {
        name: String,
        version: Option<String>,
        dispatchable: bool,
        /// What the payload builds for, when it says (REQ-SDKTARGET-001).
        /// Two cross-toolchains for one host differ ONLY here, so it has to
        /// survive the fetch or they collide on one path.
        target: Option<String>,
        bytes: Vec<u8>,
    }
    let mut tools: Vec<Fetched> = Vec::new();
    let mut matched = 0usize;
    // Entries that COULD match a platform — everything that is not a
    // composition edge. The fail-closed check below compares against this and
    // not against the manifest's whole entry list, because an `[[include]]`
    // carries no bytes and is never stamped for a platform: counting it would
    // make a layer that is ONLY a composition look like a layer whose every
    // payload was for the wrong architecture.
    let payload_entries = manifest
        .entries
        .iter()
        .filter(|e| e.kind() != Ok(crate::kind::PayloadKind::Layer))
        .count();
    // Names carried for some other platform: those with no entry here are
    // reported once the selection is done.
    let mut elsewhere = std::collections::BTreeSet::new();
    for entry in &manifest.entries {
        if !crate::platform::entry_matches(
            entry
                .annotations
                .get(crate::platform::ANN_PLATFORM)
                .map(String::as_str),
            policy.platform,
        ) {
            if let Some(name) = entry.annotations.get("eu.pulseengine.tool") {
                elsewhere.insert(name.clone());
            }
            continue;
        }
        // A composed layer is a REFERENCE, not a blob to lay down: its digest
        // names another layer's manifest, which has its own install. Skip it
        // here — install rejected it outright before, so a real composed layer
        // could not be installed at all (REQ-COMPOSE-001).
        if entry.kind() == Ok(crate::kind::PayloadKind::Layer) {
            continue;
        }
        matched += 1;
        let tool = entry
            .annotations
            .get("eu.pulseengine.tool")
            .ok_or_else(|| InstallError::UnnamedEntry {
                digest: entry.digest.clone(),
            })?
            .clone();
        let blob = source.fetch_blob(&entry.digest)?;
        if manifest_digest(&blob) != entry.digest {
            return Err(InstallError::BlobDigestMismatch {
                tool,
                digest: entry.digest.clone(),
            });
        }
        tools.push(Fetched {
            name: tool,
            version: crate::store::entry_version(entry).map(str::to_string),
            dispatchable: crate::store::entry_is_dispatchable(entry),
            target: crate::platform::entry_target(entry).map(str::to_string),
            bytes: blob,
        });
    }

    // A fully-stamped layer with nothing for this platform fails closed —
    // a wrong-architecture toolchain must not land looking installed.
    if matched == 0 && payload_entries > 0 {
        return Err(InstallError::NoPlatformEntry {
            layer: manifest.layer.to_string(),
            platform: policy.platform.to_string(),
        });
    }
    // Some entries matched, so this is not the fail-closed case above — but a
    // tool built only for other platforms will not be here, and the user is
    // owed that by name now rather than "not part of layer" at first use.
    let platform_gaps: Vec<String> = elsewhere
        .into_iter()
        .filter(|name| !tools.iter().any(|t| t.name == *name))
        .collect();

    // 6. Lay down, unless another install accepted a newer layer of the line
    // while this one was fetching.
    marks.refresh()?;
    still_accepted(marks, &mut digest_consent)?;
    let payloads: Vec<crate::store::Payload<'_>> = tools
        .iter()
        .map(|t| crate::store::Payload {
            name: t.name.as_str(),
            version: t.version.as_deref(),
            dispatchable: t.dispatchable,
            target: t.target.as_deref(),
            bytes: t.bytes.as_slice(),
        })
        .collect();
    let stored_digest = store.lay_down_payloads(&bytes, &payloads)?;
    debug_assert_eq!(stored_digest, digest);

    // Record WHICH platform these payloads were selected for, so `verify`
    // filters by the decision made here instead of re-deriving one from
    // whatever host it is run on later (varve#189).
    if let Some(entry) = store.get(&digest)? {
        crate::store::record_install_platform(&entry.root, policy.platform)?;
    }

    // Retain the signature envelope beside the payload, so `varve verify`
    // can repeat the install-time verdict offline, forever. (When transport
    // was already the bare payload — test doubles — there is nothing to keep.)
    if fetched != bytes
        && let Some(entry) = store.get(&digest)?
    {
        let path = entry.root.join(crate::reverify::ENVELOPE_FILE);
        std::fs::write(&path, &fetched).map_err(|source| StoreError::Io {
            path: path.display().to_string(),
            source,
        })?;
    }

    // 6b. Carry the layer's attestations into its root (REQ-ATTEST-002).
    // Registries publish this evidence and mirrors drop it: bandersnatch and
    // Verdaccio carry none, and every Bazel Central Registry attestation URL
    // points at github.com — so without this an air-gapped consumer receives
    // the bytes and none of the accountability, with no error saying so.
    // Persisting here is also what lets `archive` put it back on the wire.
    let mut attestations_carried = 0usize;
    let mut attestation_note = None;
    if let Some(entry) = store.get(&digest)? {
        match crate::attestcarry::carry_from_source(source, &layer_ref, &entry.root) {
            Ok(n) => attestations_carried = n,
            // Never fatal. The layer's own signature and digests decided the
            // install several steps ago; a third party's evidence being
            // missing, malformed, or unfetchable is evidence ABOUT the
            // evidence, and refusing here would hand a mirror the power to
            // make a perfectly-signed layer uninstallable.
            Err(e) => attestation_note = Some(e.to_string()),
        }
    }

    // 7. Only a fully landed layer advances the high-water mark — or the
    // cached index it was checked against (REQ-INDEXAUTH-001 clause 2).
    marks.advance(&manifest)?;
    // Asked once more now that the mark is recorded: of two installs of one
    // line at once, whichever records second sees the other's mark, so the
    // older layer is never reported as installed over a newer one.
    still_accepted(marks, &mut digest_consent)?;
    if let Some((doc, bytes)) = &accepted_index {
        index_cache.update(&line_str, bytes, doc)?;
    }

    let staleness_days = crate::rollback::staleness_warning(
        &manifest.issued_at,
        policy.now,
        policy.staleness_threshold_days,
    );
    Ok(InstallOutcome {
        digest,
        layer: manifest.layer.clone(),
        counter: manifest.counter,
        staleness_days,
        index_high_water,
        attestations_carried,
        attestation_note,
        omission_check_skipped,
        digest_consent,
        platform: policy.platform.to_string(),
        platform_gaps,
    })
}

/// Why a digest-pinned layer below the mark may NOT be installed on the pin's
/// word alone; `None` when the line's signed line-status consents
/// (REQ-ROLLBACK-002).
///
/// The pin is not trusted by itself: the digest being in the file proves the
/// reviewer chose THIS layer, not that the line still stands behind it. That
/// is the line-status's word, and it has to verify against the realm's root —
/// fetched from the source when it carries one, else the copy cached by an
/// earlier install. A yank is never overridden, and neither is an expired
/// support window; no verifiable document means no consent.
///
/// EVERY refusal here is terminal for failover (`InstallError::fails_over`),
/// including "this source carries no line-status". Consent LIFTS a protection
/// (the machine's own rollback mark), so it must not be obtainable by asking
/// another source: a lagging mirror's older line-status, from before a yank,
/// could grant consent the primary would have refused. The cost is chosen:
/// a digest-pinned rollback install is unavailable while the primary's status
/// cannot be had.
fn consent_why_not(
    manifest: &LayerManifest,
    layer_ref: &LayerRef,
    source: &dyn LayerSource,
    store_root: &std::path::Path,
    verifier: &dyn ManifestVerifier,
    now: &str,
) -> Option<String> {
    let Some(trust) = verifier.trust() else {
        return Some("there is no trust root to verify a line-status against".to_string());
    };
    let line = manifest.layer.line();
    let served = match crate::linestatus::current_line_status(
        source,
        layer_ref,
        line,
        trust,
        crate::linestatus::Published::BestEffort,
    ) {
        Ok(served) => served.map(|(_, doc)| doc),
        Err(e) => return Some(format!("the one served does not verify: {e}")),
    };
    // The registry is the party anti-rollback constrains, so what it serves
    // cannot outrank what this machine already holds: a validly-signed status
    // from BEFORE a yank, replayed, would otherwise re-enable the yanked
    // layer. The newer signed word decides, whichever side it came from.
    let cached = match crate::linestatus::StatusCache::at_root(store_root).load(line, trust) {
        Ok(cached) => cached,
        Err(e) => return Some(format!("the cached one does not verify: {e}")),
    };
    // One counter names one signed document, so which side wins a tie does
    // not matter; the greatest counter is the line's latest word.
    match [served, cached]
        .into_iter()
        .flatten()
        .max_by_key(|d| d.counter)
    {
        Some(newest) => consent_from_status(manifest, &newest, now),
        None => Some(format!(
            "none is available for line {line}: the source carries none and none was cached by \
             an earlier install"
        )),
    }
}

/// The same judgment from the line-status an earlier install cached, with no
/// source — what `varve verify` has, because it runs offline and must not
/// disagree with the install that put the layer there (REQ-ROLLBACK-002).
pub fn cached_consent_why_not(
    manifest: &LayerManifest,
    store_root: &std::path::Path,
    trust: &crate::keyroles::RealmTrust,
    now: &str,
) -> Option<String> {
    let line = manifest.layer.line();
    match crate::linestatus::StatusCache::at_root(store_root).load(line, trust) {
        Ok(Some(doc)) => consent_from_status(manifest, &doc, now),
        Ok(None) => Some(format!(
            "none is available for line {line}: the source carries none and none was cached by \
             an earlier install"
        )),
        Err(e) => Some(format!("the cached one does not verify: {e}")),
    }
}

/// What a VERIFIED line-status says about one layer, as consent: a yank or a
/// lapsed support window refuses; silence on both consents.
fn consent_from_status(
    manifest: &LayerManifest,
    doc: &crate::linestatus::LineStatus,
    now: &str,
) -> Option<String> {
    let line = manifest.layer.line();
    if doc.line != line.to_string() {
        return Some(format!(
            "the line-status served covers line {}, not {line}",
            doc.line
        ));
    }
    if let Some(floor) = doc.min_counter
        && manifest.counter < floor
    {
        return Some(format!(
            "the line-status sets a floor of counter {floor} for line {line} and this layer \
             presents {}; consent does not override the line's own floor",
            manifest.counter
        ));
    }
    let report = doc.report_for(&manifest.layer);
    if let Some(reason) = report.yanked_reason {
        return Some(format!(
            "the line-status reports layer {} YANKED ({reason}); consent does not override a yank",
            manifest.layer
        ));
    }
    if let Some(until) = &report.support_until {
        match crate::support::standing(until, now) {
            Ok(standing) if standing.is_expired() => {
                return Some(format!(
                    "the line-status reports line {line} out of support since {until}; consent \
                     does not override that"
                ));
            }
            Ok(_) => {}
            Err(e) => return Some(format!("the line-status support window is unreadable: {e}")),
        }
    }
    None
}

#[cfg(test)]
mod failover_class_tests {
    use super::*;

    // rivet: verifies REQ-MIRROR-002
    #[test]
    fn verdicts_about_genuine_bytes_and_local_failures_never_fail_over() {
        let terminal = [
            InstallError::Rollback {
                line: "l".into(),
                presented: 1,
                high_water: 2,
            },
            // A realm-signed verdict about the requested layer (a demotion),
            // not a fault of the source that served it.
            InstallError::ChannelMismatch {
                pinned: "a".into(),
                got: "b".into(),
            },
            InstallError::FirstContactNeedsPrimary { line: "l".into() },
            InstallError::IndexFirstContactNeedsPrimary { line: "l".into() },
            InstallError::LineUnknownForMirror { why: "w".into() },
            InstallError::RollbackConsentRefused {
                line: "l".into(),
                presented: 1,
                high_water: 2,
                why: "w".into(),
            },
            InstallError::BelowFloor {
                line: "l".into(),
                presented: 1,
                floor: 2,
            },
            InstallError::NoPlatformEntry {
                layer: "l".into(),
                platform: "p".into(),
            },
            InstallError::UnnamedEntry { digest: "d".into() },
            InstallError::State(RollbackError::Io {
                path: "p".into(),
                source: std::io::Error::other("x"),
            }),
        ];
        for e in &terminal {
            assert!(!e.fails_over(), "{e} must be terminal");
        }
    }

    // rivet: verifies REQ-MIRROR-002
    #[test]
    fn unavailable_unauthentic_or_substituted_bytes_fail_over() {
        let over = [
            InstallError::Source(SourceError::Transport("down".into())),
            InstallError::Source(SourceError::NotFound("x".into())),
            InstallError::DigestMismatch {
                pinned: "a".into(),
                got: "b".into(),
            },
            InstallError::LayerMismatch {
                pinned: "a".into(),
                got: "b".into(),
            },
            InstallError::BlobDigestMismatch {
                tool: "t".into(),
                digest: "d".into(),
            },
            InstallError::Manifest(ManifestError::Json("x".into())),
            InstallError::Index(crate::lineindex::IndexError::Payload("x".into())),
        ];
        for e in &over {
            assert!(e.fails_over(), "{e} must fail over");
        }
        let stale = InstallError::Index(crate::lineindex::IndexError::Stale {
            line: "l".into(),
            presented: 1,
            cached: 2,
        });
        assert!(
            stale.fails_over(),
            "a later source is judged against the same local cache, so it can never pass below it"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::fixtures::manifest_with_tools;
    use crate::pin::Pin;
    use crate::rollback::HighWaterMarks;
    use crate::source::{DirSource, MemorySource};

    struct AcceptAll;
    impl ManifestVerifier for AcceptAll {
        fn verify(&self, fetched: &[u8]) -> Result<Vec<u8>, VerifyError> {
            Ok(fetched.to_vec())
        }
    }

    struct RejectAll;
    impl ManifestVerifier for RejectAll {
        fn verify(&self, _: &[u8]) -> Result<Vec<u8>, VerifyError> {
            Err(VerifyError("untrusted signature (test)".into()))
        }
    }

    fn pin(layer: &str) -> Pin {
        Pin::parse(
            &format!(
                "manifest-version = 1\n[toolchain]\nchannel = \"qualified\"\nlayer = \"{layer}\"\n"
            ),
            "varve.toml",
        )
        .unwrap()
    }

    fn policy() -> InstallPolicy<'static> {
        InstallPolicy {
            index: None,
            now: "2026-08-07T00:00:00Z",
            staleness_threshold_days: 90,
            platform: "test-platform",
        }
    }

    /// One layer's worth of test material: manifest bytes + blobs.
    fn july() -> (Vec<u8>, Vec<(String, Vec<u8>)>) {
        let synth = b"july-synth".to_vec();
        let rivet = b"july-rivet".to_vec();
        let blobs = vec![
            (manifest_digest(&synth), synth),
            (manifest_digest(&rivet), rivet),
        ];
        let bytes = manifest_with_tools(
            "2026.07.0",
            "qualified",
            1,
            "2026-07-31T09:14:00Z",
            &[("synth", &blobs[0].0), ("rivet", &blobs[1].0)],
        );
        (bytes, blobs)
    }

    fn memory_source(manifest: &[u8], blobs: &[(String, Vec<u8>)]) -> MemorySource {
        let mut source = MemorySource::new().with_manifest(manifest);
        for (digest, bytes) in blobs {
            source = source.with_blob(digest, bytes);
        }
        source
    }

    fn setup() -> (tempfile::TempDir, Store, HighWaterMarks) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("varve-root");
        let store = Store::at(&root);
        let marks = HighWaterMarks::load(&root).unwrap();
        (tmp, store, marks)
    }

    // rivet: verifies REQ-VERIFY-001
    #[test]
    fn installs_a_verified_layer_end_to_end() {
        let (_tmp, store, mut marks) = setup();
        let (bytes, blobs) = july();
        let source = memory_source(&bytes, &blobs);
        let outcome = install(
            &pin("2026.07.0"),
            &source,
            &AcceptAll,
            &store,
            &mut marks,
            &policy(),
        )
        .unwrap();
        assert_eq!(outcome.layer.to_string(), "2026.07.0");
        assert_eq!(outcome.digest, manifest_digest(&bytes));
        // The layer is resolvable afterwards — install feeds resolution.
        let entry = store.get(&outcome.digest).unwrap().unwrap();
        assert!(store.tool_path(&entry, "synth").is_some());
        assert!(store.tool_path(&entry, "rivet").is_some());
    }

    // rivet: verifies REQ-STORE-002
    #[test]
    fn installing_two_versions_of_one_crate_lands_both_sets_of_bytes() {
        // Clause 2 through the function that actually runs it. `install`
        // collected (name, bytes) pairs and handed them to a store that wrote
        // `bin/<name>`, so the second serde's bytes landed under the first's
        // name: ONE file, the WRONG contents, and `verify` then failing on the
        // other entry with nothing explaining why.
        use crate::manifest::fixtures::manifest_with_payloads;
        let (_tmp, store, mut marks) = setup();
        let (a, b) = (
            b"serde-1.0.200-crate".to_vec(),
            b"serde-1.0.210-crate".to_vec(),
        );
        let (da, db) = (manifest_digest(&a), manifest_digest(&b));
        let bytes = manifest_with_payloads(
            "2026.07.0",
            "qualified",
            1,
            "2026-07-31T09:14:00Z",
            &[
                ("serde", "1.0.200", "crate", &da),
                ("serde", "1.0.210", "crate", &db),
            ],
        );
        let source = memory_source(&bytes, &[(da, a.clone()), (db, b.clone())]);
        let outcome = install(
            &pin("2026.07.0"),
            &source,
            &AcceptAll,
            &store,
            &mut marks,
            &policy(),
        )
        .expect("two versions of one crate is the ordinary shape of a dependency graph");

        let entry = store.get(&outcome.digest).unwrap().unwrap();
        assert_eq!(
            std::fs::read(entry.root.join("payloads/serde/1.0.200")).unwrap(),
            a
        );
        assert_eq!(
            std::fs::read(entry.root.join("payloads/serde/1.0.210")).unwrap(),
            b,
            "the second version must not have overwritten the first"
        );
        // Nothing landed under the bare name, where one version would have won.
        assert!(!entry.root.join("bin/serde").exists());
    }

    // rivet: verifies REQ-STORE-002
    #[test]
    fn a_signed_manifest_whose_entries_share_one_identity_is_refused_not_overwritten() {
        // `deposit` refuses this, but deposit is not the only producer varve
        // installs from: any realm root can sign a manifest, built by any
        // software. If two entries ever reach one path, install must fail
        // LOUDLY — writing one over the other would put the wrong bytes under
        // the right name and make `verify` fail on the innocent entry.
        use crate::manifest::fixtures::manifest_with_payloads;
        let (_tmp, store, mut marks) = setup();
        let (a, b) = (b"first-bytes".to_vec(), b"second-bytes".to_vec());
        let (da, db) = (manifest_digest(&a), manifest_digest(&b));
        let bytes = manifest_with_payloads(
            "2026.07.0",
            "qualified",
            1,
            "2026-07-31T09:14:00Z",
            &[
                ("serde", "1.0.200", "crate", &da),
                ("serde", "1.0.200", "crate", &db),
            ],
        );
        let source = memory_source(&bytes, &[(da, a), (db, b)]);
        let err = install(
            &pin("2026.07.0"),
            &source,
            &AcceptAll,
            &store,
            &mut marks,
            &policy(),
        )
        .expect_err("one identity, two payloads: the store must refuse");
        assert!(
            matches!(err, InstallError::Store(StoreError::Collision { .. })),
            "got: {err}"
        );
        assert!(store.list().unwrap().is_empty(), "nothing may be laid down");
        assert_eq!(
            marks.mark(&"2026.07".parse().unwrap()),
            None,
            "a refused install must not burn the mark"
        );
    }

    // rivet: verifies REQ-VERIFY-001
    #[test]
    fn kill_criterion_two_sources_one_verdict() {
        // The same bytes through two different transports must produce
        // identical verdicts — accept AND reject cases.
        let (bytes, blobs) = july();
        let tmp = tempfile::tempdir().unwrap();
        let dir = DirSource::at(tmp.path().join("archive"));
        dir.put(
            &bytes,
            &blobs
                .iter()
                .map(|(d, b)| (d.as_str(), b.as_slice()))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let mem = memory_source(&bytes, &blobs);

        let run = |source: &dyn LayerSource, verifier: &dyn ManifestVerifier| {
            let (_t, store, mut marks) = setup();
            install(
                &pin("2026.07.0"),
                source,
                verifier,
                &store,
                &mut marks,
                &policy(),
            )
            .map_err(|e| e.to_string())
        };

        let accept_mem = run(&mem, &AcceptAll).unwrap();
        let accept_dir = run(&dir, &AcceptAll).unwrap();
        assert_eq!(accept_mem, accept_dir, "same bytes, same acceptance");

        let reject_mem = run(&mem, &RejectAll).unwrap_err();
        let reject_dir = run(&dir, &RejectAll).unwrap_err();
        assert_eq!(reject_mem, reject_dir, "same bytes, same rejection");
    }

    // rivet: verifies REQ-VERIFY-001
    #[test]
    fn an_unverified_manifest_fetches_no_blobs_and_installs_nothing() {
        struct CountingSource {
            inner: MemorySource,
            blob_fetches: std::cell::Cell<usize>,
        }
        impl LayerSource for CountingSource {
            fn fetch_manifest(&self, layer: &LayerRef) -> Result<Vec<u8>, SourceError> {
                self.inner.fetch_manifest(layer)
            }
            fn fetch_blob(&self, digest: &str) -> Result<Vec<u8>, SourceError> {
                self.blob_fetches.set(self.blob_fetches.get() + 1);
                self.inner.fetch_blob(digest)
            }
        }
        let (_tmp, store, mut marks) = setup();
        let (bytes, blobs) = july();
        let source = CountingSource {
            inner: memory_source(&bytes, &blobs),
            blob_fetches: std::cell::Cell::new(0),
        };
        let err = install(
            &pin("2026.07.0"),
            &source,
            &RejectAll,
            &store,
            &mut marks,
            &policy(),
        )
        .unwrap_err();
        assert!(matches!(err, InstallError::Verify(_)), "got: {err}");
        assert_eq!(
            source.blob_fetches.get(),
            0,
            "no blob leaves the source before the signature verdict"
        );
        assert!(store.list().unwrap().is_empty(), "nothing laid down");
    }

    // rivet: verifies REQ-VERIFY-001
    #[test]
    fn a_source_that_alters_a_blob_is_caught_by_the_signed_digest() {
        let (_tmp, store, mut marks) = setup();
        let (bytes, blobs) = july();
        // Serve the right manifest but tamper with one blob.
        let mut source = MemorySource::new().with_manifest(&bytes);
        source = source.with_blob(&blobs[0].0, b"EVIL");
        source = source.with_blob(&blobs[1].0, &blobs[1].1);
        let err = install(
            &pin("2026.07.0"),
            &source,
            &AcceptAll,
            &store,
            &mut marks,
            &policy(),
        )
        .unwrap_err();
        assert!(
            matches!(err, InstallError::BlobDigestMismatch { .. }),
            "got: {err}"
        );
        assert!(
            store.list().unwrap().is_empty(),
            "tampered layer must not land"
        );
    }

    // rivet: verifies REQ-VERIFY-001
    #[test]
    fn a_source_that_answers_a_digest_request_with_other_bytes_is_caught() {
        struct LyingSource(Vec<u8>);
        impl LayerSource for LyingSource {
            fn fetch_manifest(&self, _: &LayerRef) -> Result<Vec<u8>, SourceError> {
                Ok(self.0.clone())
            }
            fn fetch_blob(&self, digest: &str) -> Result<Vec<u8>, SourceError> {
                Err(SourceError::NotFound(digest.into()))
            }
        }
        let (_tmp, store, mut marks) = setup();
        // Pin a digest that is NOT the digest of what the source returns.
        let (bytes, _) = july();
        let other = manifest_with_tools("2026.07.0", "qualified", 1, "2026-07-31T09:14:00Z", &[]);
        let pinned = manifest_digest(&other);
        let hex = pinned.strip_prefix("sha256:").unwrap();
        let p = Pin::parse(
            &format!(
                "manifest-version = 1\n[toolchain]\nchannel = \"qualified\"\nlayer = \"2026.07.0\"\ndigest = \"sha256:{hex}\"\n"
            ),
            "varve.toml",
        )
        .unwrap();
        let err = install(
            &p,
            &LyingSource(bytes),
            &AcceptAll,
            &store,
            &mut marks,
            &policy(),
        )
        .unwrap_err();
        assert!(
            matches!(err, InstallError::DigestMismatch { .. }),
            "got: {err}"
        );
    }

    // rivet: verifies REQ-ROLLBACK-001
    #[test]
    fn a_rolled_back_layer_is_refused_at_install() {
        let (_tmp, store, mut marks) = setup();
        // The line's high-water mark is already at 5.
        let newer = manifest_with_tools("2026.07.2", "qualified", 5, "2026-08-01T00:00:00Z", &[]);
        marks
            .advance(&LayerManifest::parse(&newer).unwrap())
            .unwrap();
        let (bytes, blobs) = july(); // counter 1 < 5
        let source = memory_source(&bytes, &blobs);
        let err = install(
            &pin("2026.07.0"),
            &source,
            &AcceptAll,
            &store,
            &mut marks,
            &policy(),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                InstallError::Rollback {
                    presented: 1,
                    high_water: 5,
                    ..
                }
            ),
            "got: {err}"
        );
        assert!(store.list().unwrap().is_empty());
    }

    /// Serves counter 1 of the line and lets another install accept counter 9
    /// of it, at the moment named.
    struct Overtaken<'a> {
        inner: MemorySource,
        root: &'a std::path::Path,
        while_fetching: bool,
    }

    impl Overtaken<'_> {
        fn another_install_accepts_a_newer_layer(&self) {
            let newer =
                manifest_with_tools("2026.07.2", "qualified", 9, "2026-08-01T00:00:00Z", &[]);
            HighWaterMarks::load(self.root)
                .unwrap()
                .advance(&LayerManifest::parse(&newer).unwrap())
                .unwrap();
        }
    }

    impl LayerSource for Overtaken<'_> {
        fn fetch_manifest(&self, layer: &LayerRef) -> Result<Vec<u8>, SourceError> {
            self.inner.fetch_manifest(layer)
        }
        fn fetch_blob(&self, digest: &str) -> Result<Vec<u8>, SourceError> {
            if self.while_fetching {
                self.another_install_accepts_a_newer_layer();
            }
            self.inner.fetch_blob(digest)
        }
        fn fetch_line_status(&self, layer: &LayerRef) -> Result<Option<Vec<u8>>, SourceError> {
            self.inner.fetch_line_status(layer)
        }
        // Asked after the layer was laid down, before its mark is recorded.
        fn fetch_attestations(
            &self,
            _: &LayerRef,
        ) -> Result<Vec<crate::attestcarry::CarriedAttestation>, SourceError> {
            if !self.while_fetching {
                self.another_install_accepts_a_newer_layer();
            }
            Ok(Vec::new())
        }
    }

    // rivet: verifies REQ-INSTALLVERIFY-001
    #[test]
    fn an_install_overtaken_by_a_newer_layer_of_its_line_is_refused() {
        for while_fetching in [true, false] {
            let (_tmp, store, mut marks) = setup();
            let (bytes, blobs) = july(); // counter 1
            let source = Overtaken {
                inner: memory_source(&bytes, &blobs),
                root: store.root(),
                while_fetching,
            };
            let err = install(
                &pin("2026.07.0"),
                &source,
                &AcceptAll,
                &store,
                &mut marks,
                &policy(),
            )
            .expect_err("a layer below the line's mark must not be reported as installed");
            assert!(
                matches!(
                    err,
                    InstallError::Rollback {
                        presented: 1,
                        high_water: 9,
                        ..
                    }
                ),
                "got: {err}"
            );
            // Overtaken while it was still fetching, it leaves no layer behind.
            assert_eq!(store.list().unwrap().is_empty(), while_fetching);
        }
    }

    // rivet: verifies REQ-ROLLBACK-001
    #[test]
    fn a_failed_install_does_not_advance_the_high_water_mark() {
        let (_tmp, store, mut marks) = setup();
        let (bytes, blobs) = july();
        // Source is missing one blob: install fails after the rollback check.
        let source = MemorySource::new()
            .with_manifest(&bytes)
            .with_blob(&blobs[0].0, &blobs[0].1);
        let err = install(
            &pin("2026.07.0"),
            &source,
            &AcceptAll,
            &store,
            &mut marks,
            &policy(),
        )
        .unwrap_err();
        assert!(
            matches!(err, InstallError::Source(SourceError::NotFound(_))),
            "got: {err}"
        );
        let m = LayerManifest::parse(&bytes).unwrap();
        assert_eq!(
            marks.mark(m.layer.line()),
            None,
            "failed install must not burn the mark"
        );
    }

    // rivet: verifies REQ-ROLLBACK-001
    #[test]
    fn staleness_is_surfaced_on_an_accepted_layer() {
        let (_tmp, store, mut marks) = setup();
        let (bytes, blobs) = july(); // issued 2026-07-31
        let source = memory_source(&bytes, &blobs);
        let policy = InstallPolicy {
            index: None,
            now: "2026-12-01T00:00:00Z",
            staleness_threshold_days: 90,
            platform: "test-platform",
        };
        let outcome = install(
            &pin("2026.07.0"),
            &source,
            &AcceptAll,
            &store,
            &mut marks,
            &policy,
        )
        .unwrap();
        assert_eq!(outcome.staleness_days, Some(123));
    }

    // rivet: verifies REQ-PLATFORM-001
    #[test]
    fn install_selects_only_entries_for_the_target_platform() {
        let (_tmp, store, mut marks) = setup();
        let here = b"here-tool".to_vec();
        let there = b"there-tool".to_vec();
        let (d_here, d_there) = (manifest_digest(&here), manifest_digest(&there));
        let bytes = crate::manifest::fixtures::manifest_with_platform_tools(
            "2026.07.0",
            "qualified",
            1,
            "2026-07-31T09:14:00Z",
            &[
                ("synth", &d_here, Some("test-platform")),
                ("synth", &d_there, Some("other-platform")),
            ],
        );
        // Only the matching blob is served — a correct install never asks
        // for the foreign one.
        let source = MemorySource::new()
            .with_manifest(&bytes)
            .with_blob(&d_here, &here);
        let policy = InstallPolicy {
            index: None,
            now: "2026-08-07T00:00:00Z",
            staleness_threshold_days: 90,
            platform: "test-platform",
        };
        let outcome = install(
            &pin("2026.07.0"),
            &source,
            &AcceptAll,
            &store,
            &mut marks,
            &policy,
        )
        .unwrap();
        let entry = store.get(&outcome.digest).unwrap().unwrap();
        assert_eq!(
            std::fs::read(store.tool_path(&entry, "synth").unwrap()).unwrap(),
            here,
            "the host-platform binary landed"
        );
        assert_eq!(outcome.platform, "test-platform");
        assert!(outcome.platform_gaps.is_empty(), "synth is built here");
    }

    // rivet: verifies REQ-PLATFORM-001
    #[test]
    fn install_reports_each_tool_with_no_build_for_the_target_and_takes_no_substitute() {
        // The Intel-macOS shape: synth is built for the target, loom only for
        // arm64 macOS and Linux. The install succeeds, names loom, and never
        // fetches (let alone lays down) either foreign loom.
        let (_tmp, store, mut marks) = setup();
        let synth = b"synth-intel".to_vec();
        let (loom_arm, loom_linux) = (b"loom-arm".to_vec(), b"loom-linux".to_vec());
        let d_synth = manifest_digest(&synth);
        let (d_arm, d_linux) = (manifest_digest(&loom_arm), manifest_digest(&loom_linux));
        let bytes = crate::manifest::fixtures::manifest_with_platform_tools(
            "2026.07.0",
            "qualified",
            1,
            "2026-07-31T09:14:00Z",
            &[
                ("synth", &d_synth, Some("x86_64-apple-darwin")),
                ("loom", &d_arm, Some("aarch64-apple-darwin")),
                ("loom", &d_linux, Some("x86_64-unknown-linux-gnu")),
                // Built here AND elsewhere: not a gap.
                (
                    "synth",
                    &manifest_digest(b"synth-arm"),
                    Some("aarch64-apple-darwin"),
                ),
            ],
        );
        let source = MemorySource::new()
            .with_manifest(&bytes)
            .with_blob(&d_synth, &synth);
        let policy = InstallPolicy {
            index: None,
            now: "2026-08-07T00:00:00Z",
            staleness_threshold_days: 90,
            platform: "x86_64-apple-darwin",
        };
        let outcome = install(
            &pin("2026.07.0"),
            &source,
            &AcceptAll,
            &store,
            &mut marks,
            &policy,
        )
        .unwrap();
        assert_eq!(outcome.platform, "x86_64-apple-darwin");
        assert_eq!(outcome.platform_gaps, ["loom"]);
        let entry = store.get(&outcome.digest).unwrap().unwrap();
        assert!(store.tool_path(&entry, "loom").is_none(), "no substitute");
    }

    // rivet: verifies REQ-PLATFORM-001
    #[test]
    fn a_layer_with_nothing_for_the_host_platform_fails_closed() {
        let (_tmp, store, mut marks) = setup();
        let there = b"there-tool".to_vec();
        let d_there = manifest_digest(&there);
        let bytes = crate::manifest::fixtures::manifest_with_platform_tools(
            "2026.07.0",
            "qualified",
            1,
            "2026-07-31T09:14:00Z",
            &[("synth", &d_there, Some("other-platform"))],
        );
        let source = MemorySource::new()
            .with_manifest(&bytes)
            .with_blob(&d_there, &there);
        let policy = InstallPolicy {
            index: None,
            now: "2026-08-07T00:00:00Z",
            staleness_threshold_days: 90,
            platform: "test-platform",
        };
        let err = install(
            &pin("2026.07.0"),
            &source,
            &AcceptAll,
            &store,
            &mut marks,
            &policy,
        )
        .unwrap_err();
        assert!(
            matches!(err, InstallError::NoPlatformEntry { .. }),
            "got: {err}"
        );
        assert!(store.list().unwrap().is_empty(), "no wrong-arch bytes land");
    }

    // rivet: verifies REQ-PLATFORM-001
    #[test]
    fn unstamped_legacy_entries_install_on_any_platform() {
        let (_tmp, store, mut marks) = setup();
        let (bytes, blobs) = july(); // fixtures without platform annotations
        let source = memory_source(&bytes, &blobs);
        let policy = InstallPolicy {
            index: None,
            now: "2026-08-07T00:00:00Z",
            staleness_threshold_days: 90,
            platform: "any-platform-at-all",
        };
        assert!(
            install(
                &pin("2026.07.0"),
                &source,
                &AcceptAll,
                &store,
                &mut marks,
                &policy
            )
            .is_ok()
        );
    }

    // rivet: verifies REQ-PIN-001
    #[test]
    fn channel_and_layer_mismatches_are_refused() {
        let (_tmp, store, mut marks) = setup();
        // Manifest says rolling; pin says qualified.
        let synth = b"s".to_vec();
        let d = manifest_digest(&synth);
        let bytes = manifest_with_tools(
            "2026.07.0",
            "rolling",
            1,
            "2026-07-31T09:14:00Z",
            &[("synth", &d)],
        );
        let source = MemorySource::new()
            .with_manifest(&bytes)
            .with_blob(&d, &synth);
        let err = install(
            &pin("2026.07.0"),
            &source,
            &AcceptAll,
            &store,
            &mut marks,
            &policy(),
        )
        .unwrap_err();
        assert!(
            matches!(err, InstallError::ChannelMismatch { .. }),
            "got: {err}"
        );
    }

    // rivet: verifies REQ-ATTEST-002
    #[test]
    fn install_carries_the_attestations_the_source_holds_into_the_installed_layer() {
        // The transport half. Binding shipped in v0.22.0 and reached nobody:
        // an attestation that stays in the producer's CI is not evidence a
        // consumer has. This asserts the evidence lands in the installed layer
        // root — the only place `archive` and `verify` can find it later.
        use crate::attest::{AttestationKind, sign, statement};
        let (sk, pk) = crate::verify::generate_root_keypair();
        let (_tmp, store, mut marks) = setup();
        let (bytes, blobs) = july();
        let layer_digest = manifest_digest(&bytes);
        let sbom = b"{\"bomFormat\":\"CycloneDX\"}";
        let st = statement(
            "2026.07.0",
            &layer_digest,
            AttestationKind::Sbom,
            sbom,
            "acme-ci",
        );
        let envelope = sign(&st, &sk, "root-1").unwrap();
        let source = memory_source(&bytes, &blobs).with_attestation(envelope.as_bytes(), sbom);

        let outcome = install(
            &pin("2026.07.0"),
            &source,
            &AcceptAll,
            &store,
            &mut marks,
            &policy(),
        )
        .unwrap();
        assert_eq!(
            outcome.attestations_carried, 1,
            "install must report what travelled"
        );
        assert_eq!(outcome.attestation_note, None);

        // …and it is really on disk, verbatim, and still binds offline.
        let entry = store.get(&outcome.digest).unwrap().unwrap();
        let carried = crate::attestcarry::read_persisted(&entry.root, "2026.07.0").unwrap();
        assert_eq!(carried.len(), 1, "the evidence reached the installed layer");
        assert_eq!(
            carried[0].bytes, sbom,
            "the attested bytes are stored VERBATIM — varve transports another party's \
             judgement, it never restates it"
        );
        let reports = crate::attestcarry::report(
            &carried,
            &layer_digest,
            "2026.07.0",
            &crate::keyroles::test_support::rt(&pk),
        );
        assert!(reports[0].binds, "reason: {:?}", reports[0].reason);
        assert_eq!(reports[0].producer, "acme-ci");
    }

    // rivet: verifies REQ-ATTEST-002
    #[test]
    fn a_source_that_loses_its_attestations_still_installs_but_says_so() {
        // Deliberate: REPORTING, not refusal. A mirror that drops the evidence
        // must not gain the power to make a correctly-signed layer
        // uninstallable — that would make varve's availability a function of
        // someone else's mirroring. But the loss must not be SILENT either:
        // silence is precisely the bandersnatch/Verdaccio failure this
        // requirement exists to surface.
        struct LosesAttestations(MemorySource);
        impl LayerSource for LosesAttestations {
            fn fetch_manifest(&self, layer: &LayerRef) -> Result<Vec<u8>, SourceError> {
                self.0.fetch_manifest(layer)
            }
            fn fetch_blob(&self, digest: &str) -> Result<Vec<u8>, SourceError> {
                self.0.fetch_blob(digest)
            }
            fn fetch_attestations(
                &self,
                _layer: &LayerRef,
            ) -> Result<Vec<crate::attestcarry::CarriedAttestation>, SourceError> {
                Err(SourceError::Transport("the mirror dropped them".into()))
            }
        }
        let (_tmp, store, mut marks) = setup();
        let (bytes, blobs) = july();
        let outcome = install(
            &pin("2026.07.0"),
            &LosesAttestations(memory_source(&bytes, &blobs)),
            &AcceptAll,
            &store,
            &mut marks,
            &policy(),
        )
        .expect("a layer whose own signature and digests are good is still a good layer");
        assert_eq!(outcome.attestations_carried, 0);
        let note = outcome
            .attestation_note
            .expect("the loss must be reported, never swallowed");
        assert!(note.contains("dropped them"), "note: {note}");
    }

    /// REQ-FIRSTCONTACT-001 end to end, through install().
    ///
    /// A machine with no marks file — a fresh checkout, a new CI runner — used
    /// to accept ANY counter on a line it had never seen, because there was
    /// nothing to compare against. That is the one moment anti-rollback
    /// protects nobody, and it is the moment worth attacking.
    // rivet: verifies REQ-FIRSTCONTACT-001
    #[test]
    fn a_new_machine_refuses_a_layer_below_the_realms_signed_floor() {
        use crate::lineindex::{IndexPolicy, IndexedLayer, LineIndex};
        let (sk, pk) = crate::verify::generate_root_keypair();
        let (_tmp, store, mut marks) = setup();

        let (bytes, blobs) = july(); // 2026.07.0, counter 1
        let mut source = MemorySource::new().with_manifest(&bytes);
        for (d, b) in &blobs {
            source = source.with_blob(d, b);
        }
        let source = source
            .with_line_index(
                LineIndex {
                    line: "2026.07".into(),
                    counter: 1,
                    issued_at: "2026-08-07T00:00:00Z".into(),
                    layers: vec![IndexedLayer {
                        layer: "2026.07.0".into(),
                        digest: manifest_digest(&bytes),
                        channel: "qualified".into(),
                        counter: 1,
                    }],
                }
                .sign(&sk, "root-1")
                .unwrap()
                .as_bytes(),
            )
            // The realm signs a floor of 5 for this line; the layer is 1.
            .with_line_status(
                crate::linestatus::LineStatus {
                    line: "2026.07".into(),
                    counter: 1,
                    issued_at: "2026-08-07T00:00:00Z".into(),
                    min_counter: Some(5),
                    support_until: None,
                    yanked: Default::default(),
                    known_problems: Vec::new(),
                }
                .sign(&sk, "root-1")
                .unwrap()
                .as_bytes(),
            );

        let policy = InstallPolicy {
            index: Some(IndexPolicy {
                realm: "acme",
                trust: crate::keyroles::test_support::leak_rt(&pk),
                required: true,
            }),
            ..policy()
        };
        let err = install(
            &pin("2026.07.0"),
            &source,
            &AcceptAll,
            &store,
            &mut marks,
            &policy,
        )
        .expect_err("a first contact below the signed floor must be refused");
        match &err {
            InstallError::BelowFloor {
                line,
                presented,
                floor,
            } => {
                assert_eq!(line, "2026.07");
                assert_eq!(*presented, 1);
                assert_eq!(*floor, 5);
            }
            other => panic!("expected BelowFloor, got {other:?}"),
        }
        // And the refusal explains why a NEW machine is the interesting case.
        assert!(err.to_string().contains("never installed"), "{err}");
    }

    /// The same layer, same realm, no stated floor: unchanged behaviour, so a
    /// realm that has not adopted this keeps installing exactly as before.
    // rivet: verifies REQ-FIRSTCONTACT-001
    #[test]
    fn a_line_whose_realm_states_no_floor_installs_as_it_always_did() {
        use crate::lineindex::{IndexPolicy, IndexedLayer, LineIndex};
        let (sk, pk) = crate::verify::generate_root_keypair();
        let (_tmp, store, mut marks) = setup();

        let (bytes, blobs) = july();
        let mut source = MemorySource::new().with_manifest(&bytes);
        for (d, b) in &blobs {
            source = source.with_blob(d, b);
        }
        let source = source
            .with_line_index(
                LineIndex {
                    line: "2026.07".into(),
                    counter: 1,
                    issued_at: "2026-08-07T00:00:00Z".into(),
                    layers: vec![IndexedLayer {
                        layer: "2026.07.0".into(),
                        digest: manifest_digest(&bytes),
                        channel: "qualified".into(),
                        counter: 1,
                    }],
                }
                .sign(&sk, "root-1")
                .unwrap()
                .as_bytes(),
            )
            .with_line_status(
                crate::linestatus::LineStatus {
                    line: "2026.07".into(),
                    counter: 1,
                    issued_at: "2026-08-07T00:00:00Z".into(),
                    min_counter: None,
                    support_until: None,
                    yanked: Default::default(),
                    known_problems: Vec::new(),
                }
                .sign(&sk, "root-1")
                .unwrap()
                .as_bytes(),
            );

        let policy = InstallPolicy {
            index: Some(IndexPolicy {
                realm: "acme",
                trust: crate::keyroles::test_support::leak_rt(&pk),
                required: true,
            }),
            ..policy()
        };
        install(
            &pin("2026.07.0"),
            &source,
            &AcceptAll,
            &store,
            &mut marks,
            &policy,
        )
        .expect("no stated floor must not change anything");
    }

    // rivet: verifies REQ-INDEXAUTH-001
    #[test]
    fn install_raises_the_mark_from_the_index_even_when_the_layer_is_hidden() {
        // Clause 4 end to end, through install() — the Uptane property. The
        // registry serves ONLY the old layer and its signature is perfect. The
        // realm's signed index says a newer one exists. Without this, the
        // registry's silence sets the bar, and the hidden layer's counter
        // never constrains anything.
        use crate::lineindex::{IndexPolicy, IndexedLayer, LineIndex};
        let (sk, pk) = crate::verify::generate_root_keypair();
        let (_tmp, store, mut marks) = setup();

        let (bytes, blobs) = july(); // 2026.07.0, counter 1
        let mut source = MemorySource::new().with_manifest(&bytes);
        for (d, b) in &blobs {
            source = source.with_blob(d, b);
        }
        let source = source.with_line_index(
            LineIndex {
                line: "2026.07".into(),
                counter: 1,
                issued_at: "2026-08-07T00:00:00Z".into(),
                layers: vec![
                    IndexedLayer {
                        layer: "2026.07.0".into(),
                        digest: manifest_digest(&bytes),
                        channel: "qualified".into(),
                        counter: 1,
                    },
                    // The layer the registry is not serving.
                    IndexedLayer {
                        layer: "2026.07.9".into(),
                        digest: "sha256:hidden".into(),
                        channel: "qualified".into(),
                        counter: 42,
                    },
                ],
            }
            .sign(&sk, "root-1")
            .unwrap()
            .as_bytes(),
        );

        let policy = InstallPolicy {
            index: Some(IndexPolicy {
                realm: "acme",
                trust: crate::keyroles::test_support::leak_rt(&pk),
                required: true,
            }),
            ..policy()
        };
        let outcome = install(
            &pin("2026.07.0"),
            &source,
            &AcceptAll,
            &store,
            &mut marks,
            &policy,
        )
        .expect("a pinned layer must install even when the line has moved on");

        // The consumer LEARNS what the realm says the line contains, even
        // though the registry never offered it.
        assert_eq!(
            outcome.index_high_water,
            Some(42),
            "the realm's assertion must reach the consumer even when the source \
             withheld the layer it refers to"
        );
        // …and the pinned layer still installed. This assertion is the whole
        // correction: an earlier draft raised the ENFORCEMENT mark to 42, and
        // this very install then failed with `rollback refused: presented 1,
        // high_water 42` — a deliberately-pinned layer made uninstallable by
        // someone else publishing. varve exists to freeze toolchains; a
        // freshness control that unfreezes them is not a fix.
        assert_eq!(outcome.layer.to_string(), "2026.07.0");
        assert_eq!(
            marks.mark(&"2026.07".parse().unwrap()),
            Some(1),
            "the mark records what this machine ACCEPTED, not what exists"
        );
    }

    // rivet: verifies REQ-INDEXAUTH-001
    #[test]
    fn a_replayed_older_index_is_refused_on_the_next_install_not_only_in_theory() {
        // Clause 2 through the pipeline. `check` has always refused a
        // regression against a `cached` document — and install passed `None`
        // for `cached`, so the rule could not fire on any real machine: there
        // was nothing that REMEMBERED. This test installs twice, and the
        // second source replays a superseded index.
        use crate::lineindex::{IndexPolicy, IndexedLayer, LineIndex};
        let (sk, pk) = crate::verify::generate_root_keypair();
        let (_tmp, store, mut marks) = setup();
        let (bytes, blobs) = july();

        let signed_index = |counter: u64| {
            LineIndex {
                line: "2026.07".into(),
                counter,
                issued_at: "2026-08-07T00:00:00Z".into(),
                layers: vec![IndexedLayer {
                    layer: "2026.07.0".into(),
                    digest: manifest_digest(&bytes),
                    channel: "qualified".into(),
                    counter: 1,
                }],
            }
            .sign(&sk, "root-1")
            .unwrap()
        };
        // Counting the blob fetches is what makes this test able to tell WHERE
        // the refusal happened. Without it the test passed with `check` handed
        // `None` for the cached document, because the cache's own write-time
        // regression guard raised the identical error — after the layer had
        // been fetched, laid down, and the mark advanced. Same message, wholly
        // different behaviour, and the version that only compared messages
        // could not see the difference.
        struct CountingSource {
            inner: MemorySource,
            blob_fetches: std::cell::Cell<usize>,
        }
        impl LayerSource for CountingSource {
            fn fetch_manifest(&self, layer: &LayerRef) -> Result<Vec<u8>, SourceError> {
                self.inner.fetch_manifest(layer)
            }
            fn fetch_blob(&self, digest: &str) -> Result<Vec<u8>, SourceError> {
                self.blob_fetches.set(self.blob_fetches.get() + 1);
                self.inner.fetch_blob(digest)
            }
            fn fetch_line_index(&self, line: &str) -> Result<Option<Vec<u8>>, SourceError> {
                self.inner.fetch_line_index(line)
            }
            fn served_layers(&self, line: &str) -> Result<Option<Vec<String>>, SourceError> {
                self.inner.served_layers(line)
            }
        }
        let source_with = |envelope: &str| {
            let mut s = MemorySource::new().with_manifest(&bytes);
            for (d, b) in &blobs {
                s = s.with_blob(d, b);
            }
            CountingSource {
                inner: s.with_line_index(envelope.as_bytes()),
                blob_fetches: std::cell::Cell::new(0),
            }
        };
        let policy = InstallPolicy {
            index: Some(IndexPolicy {
                realm: "acme",
                trust: crate::keyroles::test_support::leak_rt(&pk),
                required: true,
            }),
            ..policy()
        };

        install(
            &pin("2026.07.0"),
            &source_with(&signed_index(9)),
            &AcceptAll,
            &store,
            &mut marks,
            &policy,
        )
        .expect("the first install accepts index #9");

        // A second source — a stale mirror, or an attacker who kept a copy of
        // a pre-yank index — offers #4. Everything about it verifies.
        let replay = source_with(&signed_index(4));
        let err = install(
            &pin("2026.07.0"),
            &replay,
            &AcceptAll,
            &store,
            &mut marks,
            &policy,
        )
        .expect_err("a superseded index must not be replayable over the held one");
        assert_eq!(
            replay.blob_fetches.get(),
            0,
            "the index check runs BEFORE anything is fetched or laid down — a \
             refusal discovered only when the cache was written would already \
             have installed the layer and advanced the mark"
        );
        assert!(
            matches!(
                err,
                InstallError::Index(crate::lineindex::IndexError::Stale {
                    presented: 4,
                    cached: 9,
                    ..
                })
            ),
            "got: {err}"
        );
        assert!(
            err.to_string().contains('4') && err.to_string().contains('9'),
            "names both counters: {err}"
        );

        // …and the held document is still #9, so a third attempt at the same
        // replay fails the same way rather than sliding down.
        assert_eq!(
            crate::lineindex::IndexCache::at_root(store.root())
                .load("2026.07")
                .unwrap()
                .unwrap()
                .counter,
            9
        );
    }

    // rivet: verifies REQ-INDEXAUTH-001
    #[test]
    fn install_refuses_a_source_that_hides_an_indexed_layer() {
        // Clause 3 through install(). Every byte this source serves verifies;
        // the defect is what it withholds.
        use crate::lineindex::{IndexPolicy, IndexedLayer, LineIndex};
        let (sk, pk) = crate::verify::generate_root_keypair();
        let (_tmp, store, mut marks) = setup();

        let (bytes, blobs) = july();
        let mut source = MemorySource::new().with_manifest(&bytes);
        for (d, b) in &blobs {
            source = source.with_blob(d, b);
        }
        // It admits to serving only the old layer, while the realm's index
        // names another.
        let source = source.serving(&["2026.07.0"]).with_line_index(
            LineIndex {
                line: "2026.07".into(),
                counter: 1,
                issued_at: "2026-08-07T00:00:00Z".into(),
                layers: vec![IndexedLayer {
                    layer: "2026.07.5".into(),
                    digest: "sha256:withheld".into(),
                    channel: "qualified".into(),
                    counter: 5,
                }],
            }
            .sign(&sk, "root-1")
            .unwrap()
            .as_bytes(),
        );

        let policy = InstallPolicy {
            index: Some(IndexPolicy {
                realm: "acme",
                trust: crate::keyroles::test_support::leak_rt(&pk),
                required: true,
            }),
            ..policy()
        };
        let err = install(
            &pin("2026.07.0"),
            &source,
            &AcceptAll,
            &store,
            &mut marks,
            &policy,
        )
        .expect_err("a source hiding an indexed layer must be refused");
        let msg = err.to_string();
        assert!(msg.contains("2026.07.5"), "names the hidden layer: {msg}");
        // Nothing was laid down on the strength of a dishonest listing.
        assert!(store.list().unwrap().is_empty(), "no install on a refusal");
    }

    // ---- REQ-ROLLBACK-002: a digest in the pin is consent --------------------

    /// Two layers of ONE line: 2026.07.0 (counter 1) and 2026.07.1 (counter 2),
    /// and a source that serves both.
    struct Consent {
        _tmp: tempfile::TempDir,
        store: Store,
        marks: HighWaterMarks,
        older: Vec<u8>,
        newer: Vec<u8>,
        source: MemorySource,
        sk: Vec<u8>,
        pk: Vec<u8>,
    }

    fn layer_of(name: &str, counter: u64, tag: &str) -> (Vec<u8>, Vec<(String, Vec<u8>)>) {
        let blob = format!("{tag}-tool").into_bytes();
        let blobs = vec![(manifest_digest(&blob), blob)];
        let bytes = manifest_with_tools(
            name,
            "qualified",
            counter,
            "2026-07-31T09:14:00Z",
            &[("synth", &blobs[0].0)],
        );
        (bytes, blobs)
    }

    fn consent_fixture() -> Consent {
        let (sk, pk) = crate::verify::generate_root_keypair();
        let (_tmp, store, marks) = setup();
        let (older, ob) = layer_of("2026.07.0", 1, "old");
        let (newer, nb) = layer_of("2026.07.1", 2, "new");
        let mut source = MemorySource::new()
            .with_manifest(&older)
            .with_manifest(&newer);
        for (d, b) in ob.iter().chain(nb.iter()) {
            source = source.with_blob(d, b);
        }
        Consent {
            _tmp,
            store,
            marks,
            older,
            newer,
            source,
            sk,
            pk,
        }
    }

    fn status_for(
        line: &str,
        support_until: Option<&str>,
        yanked: &[(&str, &str)],
        sk: &[u8],
    ) -> Vec<u8> {
        status_numbered(1, line, support_until, yanked, sk)
    }

    fn status_numbered(
        counter: u64,
        line: &str,
        support_until: Option<&str>,
        yanked: &[(&str, &str)],
        sk: &[u8],
    ) -> Vec<u8> {
        crate::linestatus::LineStatus {
            line: line.into(),
            counter,
            issued_at: "2026-08-01T00:00:00Z".into(),
            support_until: support_until.map(str::to_string),
            min_counter: None,
            yanked: yanked
                .iter()
                .map(|(l, r)| (l.to_string(), r.to_string()))
                .collect(),
            known_problems: Vec::new(),
        }
        .sign(sk, "root-1")
        .unwrap()
        .as_bytes()
        .to_vec()
    }

    fn digest_pin(layer: &str, digest: &str) -> Pin {
        Pin::parse(
            &format!(
                "manifest-version = 1\n[toolchain]\nchannel = \"qualified\"\nlayer = \"{layer}\"\ndigest = \"{digest}\"\n"
            ),
            "varve.toml",
        )
        .unwrap()
    }

    /// Accepts every manifest and names a root, as `PinnedKeyVerifier` does.
    struct AcceptWithRoot(crate::keyroles::RealmTrust);
    impl ManifestVerifier for AcceptWithRoot {
        fn verify(&self, fetched: &[u8]) -> Result<Vec<u8>, VerifyError> {
            Ok(fetched.to_vec())
        }
        fn trust(&self) -> Option<&crate::keyroles::RealmTrust> {
            Some(&self.0)
        }
    }

    /// Install the NEWER layer by name, advancing the machine's mark to 2.
    fn see_the_newer(f: &mut Consent) {
        install(
            &pin("2026.07.1"),
            &f.source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .unwrap();
        assert_eq!(f.marks.mark(&"2026.07".parse().unwrap()), Some(2));
    }

    // rivet: verifies REQ-INSTALLVERIFY-001
    #[test]
    fn a_digest_pin_overtaken_by_a_newer_layer_is_asked_for_its_consent_then() {
        for while_fetching in [true, false] {
            for supported in [true, false] {
                let mut f = consent_fixture();
                let mut inner = std::mem::replace(&mut f.source, MemorySource::new());
                if supported {
                    inner = inner.with_line_status(&status_for(
                        "2026.07",
                        Some("2027-01-01"),
                        &[],
                        &f.sk,
                    ));
                }
                let source = Overtaken {
                    inner,
                    root: f.store.root(),
                    while_fetching,
                };
                let result = install(
                    &digest_pin("2026.07.0", &manifest_digest(&f.older)),
                    &source,
                    &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
                    &f.store,
                    &mut f.marks,
                    &policy(),
                );
                if supported {
                    let consent = result
                        .expect("the line supports the pinned layer")
                        .digest_consent
                        .expect("the install must say so");
                    assert_eq!((consent.presented, consent.high_water), (1, 9));
                } else {
                    let err = result.expect_err("nothing consents");
                    assert!(
                        matches!(
                            err,
                            InstallError::RollbackConsentRefused { high_water: 9, .. }
                        ),
                        "got: {err}"
                    );
                }
            }
        }
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn a_digest_pinned_older_layer_the_line_supports_installs_past_the_mark() {
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let source =
            source.with_line_status(&status_for("2026.07", Some("2027-01-01"), &[], &f.sk));
        let digest = manifest_digest(&f.older);
        let outcome = install(
            &digest_pin("2026.07.0", &digest),
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect("a digest-pinned, supported, unyanked layer installs past the mark");
        assert_eq!(outcome.counter, 1);
        let consent = outcome.digest_consent.expect("the install must say so");
        assert_eq!(consent.high_water, 2);
        assert_eq!(consent.presented, 1);
        assert_eq!(consent.digest, digest);
        let note = consent.note();
        for needle in [
            digest.as_str(),
            "counter 1",
            "counter 2",
            "2026.07",
            "supported",
            "not yanked",
        ] {
            assert!(note.contains(needle), "{needle} missing from: {note}");
        }
        // Clause 3: installing the older layer must NOT lower the mark.
        assert_eq!(f.marks.mark(&"2026.07".parse().unwrap()), Some(2));
        assert!(f.store.get(&digest).unwrap().is_some());
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn an_install_at_or_above_the_mark_carries_no_consent_note() {
        let mut f = consent_fixture();
        let digest = manifest_digest(&f.newer);
        let outcome = install(
            &digest_pin("2026.07.1", &digest),
            &f.source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .unwrap();
        assert_eq!(outcome.digest_consent, None);
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn resolution_by_name_keeps_the_refusal_even_with_a_supporting_line_status() {
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let source = source.with_line_status(&status_for("2026.07", None, &[], &f.sk));
        let err = install(
            &pin("2026.07.0"),
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect_err("a name is not consent");
        assert!(
            matches!(
                err,
                InstallError::Rollback {
                    presented: 1,
                    high_water: 2,
                    ..
                }
            ),
            "{err:?}"
        );
        assert!(f.store.get(&manifest_digest(&f.older)).unwrap().is_none());
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn a_yank_is_not_overridden_by_a_digest() {
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let source = source.with_line_status(&status_for(
            "2026.07",
            None,
            &[("2026.07.0", "regression in synth")],
            &f.sk,
        ));
        let err = install(
            &digest_pin("2026.07.0", &manifest_digest(&f.older)),
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect_err("a yanked layer stays refused");
        let msg = err.to_string();
        assert!(
            matches!(err, InstallError::RollbackConsentRefused { .. }),
            "{msg}"
        );
        assert!(
            msg.contains("YANKED") && msg.contains("regression in synth"),
            "{msg}"
        );
        assert!(f.store.get(&manifest_digest(&f.older)).unwrap().is_none());
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn an_expired_support_window_is_not_overridden_by_a_digest() {
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        // policy().now is 2026-08-07.
        let source =
            source.with_line_status(&status_for("2026.07", Some("2026-08-06"), &[], &f.sk));
        let err = install(
            &digest_pin("2026.07.0", &manifest_digest(&f.older)),
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect_err("an out-of-support layer stays refused");
        let msg = err.to_string();
        assert!(
            matches!(err, InstallError::RollbackConsentRefused { .. }),
            "{msg}"
        );
        assert!(msg.contains("out of support"), "{msg}");
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn the_last_supported_day_still_consents() {
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let source =
            source.with_line_status(&status_for("2026.07", Some("2026-08-07"), &[], &f.sk));
        install(
            &digest_pin("2026.07.0", &manifest_digest(&f.older)),
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect("the horizon day is still supported");
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn no_line_status_at_all_refuses_and_says_consent_needs_one() {
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let err = install(
            &digest_pin("2026.07.0", &manifest_digest(&f.older)),
            &f.source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect_err("the pin alone is not trusted");
        let msg = err.to_string();
        assert!(
            matches!(err, InstallError::RollbackConsentRefused { .. }),
            "{msg}"
        );
        assert!(
            msg.contains("digest consent needs a verifiable line-status"),
            "{msg}"
        );
        assert!(f.store.get(&manifest_digest(&f.older)).unwrap().is_none());
    }

    // rivet: verifies REQ-MIRROR-002
    #[test]
    fn every_refusal_of_digest_consent_is_terminal_so_no_mirror_can_grant_it() {
        // Consent LIFTS a protection (the machine's own rollback mark), so it
        // must not be obtainable by asking another source: a lagging mirror's
        // older line-status, from before a yank, could grant what the primary
        // would refuse. Availability is the price, and it is chosen.
        let refusal = |f: &mut Consent, source: MemorySource, v: &dyn ManifestVerifier| {
            install(
                &digest_pin("2026.07.0", &manifest_digest(&f.older)),
                &source,
                v,
                &f.store,
                &mut f.marks,
                &policy(),
            )
            .expect_err("refused")
        };
        // No status carried by this source.
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let pk = f.pk.clone();
        let err = refusal(
            &mut f,
            source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&pk)),
        );
        assert!(
            matches!(err, InstallError::RollbackConsentRefused { .. }),
            "{err}"
        );
        assert!(
            !err.fails_over(),
            "an absent status must not send us elsewhere: {err}"
        );

        // A status that does not verify.
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let (other_sk, _) = crate::verify::generate_root_keypair();
        let source = std::mem::replace(&mut f.source, MemorySource::new())
            .with_line_status(&status_for("2026.07", None, &[], &other_sk));
        let pk = f.pk.clone();
        let err = refusal(
            &mut f,
            source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&pk)),
        );
        assert!(
            !err.fails_over(),
            "an unverifiable status must not send us elsewhere: {err}"
        );

        // A verified yank, a verified lapsed window, and no trust root.
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let source = std::mem::replace(&mut f.source, MemorySource::new()).with_line_status(
            &status_for("2026.07", None, &[("2026.07.0", "regression")], &f.sk),
        );
        let pk = f.pk.clone();
        let err = refusal(
            &mut f,
            source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&pk)),
        );
        assert!(!err.fails_over(), "a verified yank is terminal: {err}");

        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let source = std::mem::replace(&mut f.source, MemorySource::new())
            .with_line_status(&status_for("2026.07", Some("2026-08-06"), &[], &f.sk));
        let pk = f.pk.clone();
        let err = refusal(
            &mut f,
            source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&pk)),
        );
        assert!(!err.fails_over(), "a verified expiry is terminal: {err}");

        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let source = std::mem::replace(&mut f.source, MemorySource::new())
            .with_line_status(&status_for("2026.07", None, &[], &f.sk));
        let err = refusal(&mut f, source, &AcceptAll);
        assert!(!err.fails_over(), "no root is local: {err}");
    }

    // rivet: verifies REQ-MIRROR-002
    #[test]
    fn a_mirror_is_never_asked_to_consent_even_when_its_status_would() {
        // The status SUPPORTS the layer, so from the primary this installs
        // (see `a_cached_line_status_consents...` and `the_last_supported_day`).
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let source = source.with_line_status(&status_for("2026.07", None, &[], &f.sk));
        let pin = digest_pin("2026.07.0", &manifest_digest(&f.older));
        let ok = install_from(
            &pin,
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
            true,
        );
        assert!(ok.is_ok(), "the primary may grant consent: {ok:?}");

        // The same pin, same status, from a MIRROR: refused, and terminal.
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let source = source.with_line_status(&status_for("2026.07", None, &[], &f.sk));
        let err = install_from(
            &pin,
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
            false,
        )
        .expect_err("a mirror cannot grant consent");
        assert!(
            matches!(err, InstallError::RollbackConsentRefused { .. }),
            "{err}"
        );
        assert!(
            err.to_string()
                .contains("only taken from the realm's primary"),
            "{err}"
        );
        assert!(!err.fails_over());
        assert!(f.store.get(&manifest_digest(&f.older)).unwrap().is_none());
    }

    fn first_contact(
        f: &mut Consent,
        source: &MemorySource,
        primary: bool,
    ) -> Result<InstallOutcome, InstallError> {
        first_contact_from(f, source, primary)
    }

    fn first_contact_from(
        f: &mut Consent,
        source: &dyn LayerSource,
        primary: bool,
    ) -> Result<InstallOutcome, InstallError> {
        let pk = f.pk.clone();
        let policy = InstallPolicy {
            index: Some(crate::lineindex::IndexPolicy {
                realm: "acme",
                trust: crate::keyroles::test_support::leak_rt(&pk),
                required: false,
            }),
            ..policy()
        };
        install_from(
            &digest_pin("2026.07.0", &manifest_digest(&f.older)),
            source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&pk)),
            &f.store,
            &mut f.marks,
            &policy,
            primary,
        )
    }

    // rivet: verifies REQ-MIRROR-002
    #[test]
    fn a_first_contact_is_refused_to_a_mirror_whatever_status_it_carries() {
        // No mark and no cached status for the line: nothing bounds a mirror.
        // Not even a genuine status that VERIFIES helps: an old one states no
        // raised floor, and the machine cannot tell it is old.
        for status in [
            None,
            Some(("2026.07", false)), // genuine, same line, states no floor
            Some(("2026.07", true)),  // forged
            Some(("2026.06", false)), // another line
        ] {
            let mut f = consent_fixture();
            let (other_sk, _) = crate::verify::generate_root_keypair();
            let mut source = std::mem::replace(&mut f.source, MemorySource::new());
            if let Some((line, forged)) = status {
                let sk = if forged { &other_sk } else { &f.sk };
                source = source.with_line_status(&status_for(line, None, &[], sk));
            }
            let err = first_contact(&mut f, &source, false)
                .expect_err("a mirror must not answer a first contact");
            assert!(
                matches!(err, InstallError::FirstContactNeedsPrimary { .. }),
                "{err}"
            );
            assert!(
                err.to_string()
                    .contains("first contact with line 2026.07 needs the realm's primary"),
                "{err}"
            );
            assert!(!err.fails_over(), "no other mirror can do better");
            assert!(f.store.get(&manifest_digest(&f.older)).unwrap().is_none());
        }
    }

    // rivet: verifies REQ-MIRROR-002
    #[test]
    fn a_mirror_is_asked_nothing_before_a_first_contact_is_refused() {
        // The refusal comes before any fetch: a source that panics if touched.
        struct Untouched;
        impl LayerSource for Untouched {
            fn fetch_manifest(&self, _: &LayerRef) -> Result<Vec<u8>, SourceError> {
                panic!("a mirror was asked about a first contact");
            }
            fn fetch_blob(&self, _: &str) -> Result<Vec<u8>, SourceError> {
                panic!("a mirror was asked about a first contact");
            }
        }
        let mut f = consent_fixture();
        let err = first_contact_from(&mut f, &Untouched, false).expect_err("refused");
        assert!(matches!(err, InstallError::FirstContactNeedsPrimary { .. }));
    }

    // rivet: verifies REQ-MIRROR-002
    #[test]
    fn the_primary_answers_a_first_contact_and_history_of_either_kind_admits_a_mirror() {
        // The primary may omit the status (a stated, pre-existing residual).
        let mut f = consent_fixture();
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        first_contact(&mut f, &source, true).expect("the primary answers a first contact");

        // History as a high-water MARK admits a mirror.
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let newer = digest_pin("2026.07.1", &manifest_digest(&f.newer));
        let pk = f.pk.clone();
        let policy = InstallPolicy {
            index: Some(crate::lineindex::IndexPolicy {
                realm: "acme",
                trust: crate::keyroles::test_support::leak_rt(&pk),
                required: false,
            }),
            ..policy()
        };
        let outcome = install_from(
            &newer,
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&pk)),
            &f.store,
            &mut f.marks,
            &policy,
            false,
        )
        .expect("a mark is history");
        assert_eq!(
            outcome.omission_check_skipped,
            Some(OmissionSkipped::NoIndex),
            "a mirror with no index could not run the omission check"
        );

        // History as a cached LINE-STATUS alone (no mark) also admits one.
        let mut f = consent_fixture();
        let line: crate::layer::Line = "2026.07".parse().unwrap();
        let envelope = status_for("2026.07", None, &[], &f.sk);
        let doc = crate::linestatus::LineStatus::verify_and_parse(
            &envelope,
            &crate::keyroles::test_support::rt(&f.pk),
        )
        .unwrap();
        crate::linestatus::StatusCache::at_root(f.store.root())
            .update(&line, &envelope, &doc)
            .unwrap();
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        first_contact(&mut f, &source, false).expect("a cached status is history");
    }

    /// A status document with a stated `min_counter`, signed by `sk`.
    fn status_with_floor(counter: u64, min_counter: Option<u64>, sk: &[u8]) -> Vec<u8> {
        crate::linestatus::LineStatus {
            line: "2026.07".into(),
            counter,
            issued_at: "2026-08-01T00:00:00Z".into(),
            support_until: None,
            min_counter,
            yanked: Default::default(),
            known_problems: Vec::new(),
        }
        .sign(sk, "root-1")
        .unwrap()
        .into_bytes()
    }

    /// No MARK for the line, but a verified status #3 cached with a raised
    /// floor of 5. Installing layer counter 4 from `source` as the primary or a
    /// mirror: the outcome.
    fn install_four_against_a_cached_floor(
        source_status: Option<Vec<u8>>,
        cached: Vec<u8>,
        pk: &[u8],
        primary: bool,
    ) -> Result<InstallOutcome, InstallError> {
        let (_tmp, store, mut marks) = setup();
        let (bytes, blobs) = layer_of("2026.07.2", 4, "four");
        let mut source = MemorySource::new().with_manifest(&bytes);
        for (d, b) in &blobs {
            source = source.with_blob(d, b);
        }
        if let Some(status) = &source_status {
            source = source.with_line_status(status);
        }
        let line: crate::layer::Line = "2026.07".parse().unwrap();
        let doc = crate::linestatus::LineStatus::verify_and_parse(
            &cached,
            &crate::keyroles::test_support::rt(pk),
        )
        .unwrap();
        crate::linestatus::StatusCache::at_root(store.root())
            .update(&line, &cached, &doc)
            .unwrap();
        let policy = InstallPolicy {
            index: Some(crate::lineindex::IndexPolicy {
                realm: "acme",
                trust: crate::keyroles::test_support::leak_rt(pk),
                required: false,
            }),
            ..policy()
        };
        install_from(
            &pin("2026.07.2"),
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(pk)),
            &store,
            &mut marks,
            &policy,
            primary,
        )
    }

    // rivet: verifies REQ-MIRROR-002
    #[test]
    fn a_floor_this_machine_already_recorded_is_not_lowered_by_what_a_source_serves() {
        let (sk, pk) = crate::verify::generate_root_keypair();
        let cached = || status_with_floor(3, Some(5), &sk);
        for primary in [false, true] {
            // The source serves an OLDER status that states no floor.
            let err = install_four_against_a_cached_floor(
                Some(status_with_floor(1, None, &sk)),
                cached(),
                &pk,
                primary,
            )
            .expect_err("counter 4 is below the recorded floor of 5");
            assert!(
                matches!(err, InstallError::BelowFloor { floor: 5, .. }),
                "primary={primary}: {err}"
            );
            // The source serves no status at all.
            let err = install_four_against_a_cached_floor(None, cached(), &pk, primary)
                .expect_err("silence does not lower a recorded floor");
            assert!(
                matches!(err, InstallError::BelowFloor { floor: 5, .. }),
                "primary={primary}: {err}"
            );
            // The source serves a status that does not verify.
            let (other_sk, _) = crate::verify::generate_root_keypair();
            let err = install_four_against_a_cached_floor(
                Some(status_with_floor(9, None, &other_sk)),
                cached(),
                &pk,
                primary,
            )
            .expect_err("a forged status does not lower it either");
            assert!(matches!(err, InstallError::BelowFloor { .. }), "{err}");
        }
    }

    // rivet: verifies REQ-MIRROR-002
    #[test]
    fn the_newer_verified_status_decides_the_floor_whichever_side_holds_it() {
        let (sk, pk) = crate::verify::generate_root_keypair();
        // The source serves a NEWER status (#4) with a higher floor: it binds.
        let err = install_four_against_a_cached_floor(
            Some(status_with_floor(4, Some(7), &sk)),
            status_with_floor(3, Some(2), &sk),
            &pk,
            false,
        )
        .expect_err("the newer status raised the floor to 7");
        assert!(
            matches!(err, InstallError::BelowFloor { floor: 7, .. }),
            "{err}"
        );
        // A newer status that LOWERS the floor is the realm's later word, and
        // the cached one is outranked by it (counter 4 clears a floor of 2).
        install_four_against_a_cached_floor(
            Some(status_with_floor(4, Some(2), &sk)),
            status_with_floor(3, Some(5), &sk),
            &pk,
            false,
        )
        .expect("the newer word lowered the floor");
    }

    // rivet: verifies REQ-MIRROR-002
    #[test]
    fn a_mirror_that_carries_an_index_but_cannot_enumerate_leaves_the_omission_check_unrun() {
        // History as a MARK, so a mirror may answer.
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let pk = f.pk.clone();
        let index = crate::lineindex::LineIndex {
            line: "2026.07".into(),
            counter: 1,
            issued_at: "2026-08-07T00:00:00Z".into(),
            layers: vec![crate::lineindex::IndexedLayer {
                layer: "2026.07.1".into(),
                digest: manifest_digest(&f.newer),
                channel: "qualified".into(),
                counter: 2,
            }],
        }
        .sign(&f.sk, "root-1")
        .unwrap();
        // The source carries the index but, like a directory or OCI layout,
        // cannot ENUMERATE what it serves (`served_layers` is None).
        let source =
            std::mem::replace(&mut f.source, MemorySource::new()).with_line_index(index.as_bytes());
        let policy = InstallPolicy {
            index: Some(crate::lineindex::IndexPolicy {
                realm: "acme",
                trust: crate::keyroles::test_support::leak_rt(&pk),
                required: false,
            }),
            ..policy()
        };
        let newer = digest_pin("2026.07.1", &manifest_digest(&f.newer));
        let outcome = install_from(
            &newer,
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&pk)),
            &f.store,
            &mut f.marks,
            &policy,
            false,
        )
        .expect("history lets a mirror answer");
        assert_eq!(
            outcome.omission_check_skipped,
            Some(OmissionSkipped::CannotEnumerate),
            "an index it cannot compare with a listing is a check that could not run"
        );
        // The same source as the PRIMARY reports nothing skipped.
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let source =
            std::mem::replace(&mut f.source, MemorySource::new()).with_line_index(index.as_bytes());
        let outcome = install_from(
            &newer,
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&pk)),
            &f.store,
            &mut f.marks,
            &policy,
            true,
        )
        .unwrap();
        assert_eq!(outcome.omission_check_skipped, None);
    }

    // rivet: verifies REQ-MIRROR-002
    #[test]
    fn a_digest_install_refuses_a_mirror_before_contacting_it_when_there_is_no_history() {
        struct Untouched;
        impl LayerSource for Untouched {
            fn fetch_manifest(&self, _: &LayerRef) -> Result<Vec<u8>, SourceError> {
                panic!("a mirror was contacted for a first contact");
            }
            fn fetch_blob(&self, _: &str) -> Result<Vec<u8>, SourceError> {
                panic!("a mirror was contacted for a first contact");
            }
        }
        let line: crate::layer::Line = "2026.07".parse().unwrap();
        let mut f = consent_fixture();
        let pk = f.pk.clone();
        let err = install_by_digest_from(
            &manifest_digest(&f.older),
            &Untouched,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&pk)),
            &f.store,
            &mut f.marks,
            &policy(),
            DigestRole::Mirror {
                expected_line: Ok(&line),
            },
        )
        .expect_err("no history, no mirror");
        assert!(
            matches!(err, InstallError::FirstContactNeedsPrimary { .. }),
            "{err}"
        );
        assert!(!err.fails_over());
        // An include whose line CANNOT be known: refused in words that say so,
        // not as a missing history. Absent and unparseable read differently.
        for why in [
            "the include names no layer",
            "the include's layer name \"x\" is not a valid layer id",
        ] {
            let mut f = consent_fixture();
            let err = install_by_digest_from(
                &manifest_digest(&f.older),
                &Untouched,
                &AcceptWithRoot(crate::keyroles::test_support::rt(&pk)),
                &f.store,
                &mut f.marks,
                &policy(),
                DigestRole::Mirror {
                    expected_line: Err(why.to_string()),
                },
            )
            .unwrap_err();
            assert!(
                matches!(&err, InstallError::LineUnknownForMirror { why: w } if w == why),
                "{err}"
            );
            assert!(err.to_string().contains(why), "{err}");
            assert!(!err.to_string().contains("no history"), "{err}");
            assert!(!err.fails_over());
        }
    }

    // rivet: verifies REQ-MIRROR-002
    #[test]
    fn a_digest_install_from_a_mirror_proceeds_when_the_expected_line_has_history() {
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let pk = f.pk.clone();
        let line: crate::layer::Line = "2026.07".parse().unwrap();
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        install_by_digest_from(
            &manifest_digest(&f.newer),
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&pk)),
            &f.store,
            &mut f.marks,
            &policy(),
            DigestRole::Mirror {
                expected_line: Ok(&line),
            },
        )
        .expect("history for the line admits a mirror");
        // History for ANOTHER line does not.
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let other: crate::layer::Line = "2026.06".parse().unwrap();
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let err = install_by_digest_from(
            &manifest_digest(&f.newer),
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&pk)),
            &f.store,
            &mut f.marks,
            &policy(),
            DigestRole::Mirror {
                expected_line: Ok(&other),
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, InstallError::FirstContactNeedsPrimary { .. }),
            "{err}"
        );
    }

    // rivet: verifies REQ-MIRROR-002
    #[test]
    fn an_include_that_names_one_line_but_digests_another_is_refused_terminally() {
        // The include NAMES a layer of line 2026.07 (which this machine has
        // history for) but the DIGEST is a layer of line 2026.06 (which it does
        // not). The early check passes on the named line; install_inner then
        // checks the REAL manifest's line and refuses.
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let (other_layer, other_blobs) = layer_of("2026.06.0", 1, "elsewhere");
        let mut source =
            std::mem::replace(&mut f.source, MemorySource::new()).with_manifest(&other_layer);
        for (d, b) in &other_blobs {
            source = source.with_blob(d, b);
        }
        let named: crate::layer::Line = "2026.07".parse().unwrap();
        let pk = f.pk.clone();
        let err = install_by_digest_from(
            &manifest_digest(&other_layer),
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&pk)),
            &f.store,
            &mut f.marks,
            &policy(),
            DigestRole::Mirror {
                expected_line: Ok(&named),
            },
        )
        .expect_err("a mislabelled include");
        assert!(
            matches!(&err, InstallError::FirstContactNeedsPrimary { line } if line == "2026.06"),
            "{err}"
        );
        assert!(!err.fails_over());
        assert!(
            f.store
                .get(&manifest_digest(&other_layer))
                .unwrap()
                .is_none(),
            "nothing may be installed"
        );
    }

    // rivet: verifies REQ-MIRROR-002
    #[test]
    fn a_primary_install_never_reports_a_skipped_omission_check() {
        let mut f = consent_fixture();
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let outcome = first_contact(&mut f, &source, true).unwrap();
        assert_eq!(outcome.omission_check_skipped, None);
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn a_verifier_that_names_no_root_cannot_verify_a_status_so_it_is_refused() {
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let source = source.with_line_status(&status_for("2026.07", None, &[], &f.sk));
        let err = install(
            &digest_pin("2026.07.0", &manifest_digest(&f.older)),
            &source,
            &AcceptAll,
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect_err("no root, no consent");
        assert!(err.to_string().contains("no trust root"), "{err}");
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn a_status_signed_by_another_root_gives_no_consent() {
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let (other_sk, _) = crate::verify::generate_root_keypair();
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let source = source.with_line_status(&status_for("2026.07", None, &[], &other_sk));
        let err = install(
            &digest_pin("2026.07.0", &manifest_digest(&f.older)),
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect_err("a forged status must not consent");
        assert!(
            matches!(err, InstallError::RollbackConsentRefused { .. }),
            "{err}"
        );
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn a_status_for_another_line_gives_no_consent() {
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let source = source.with_line_status(&status_for("2026.06", None, &[], &f.sk));
        let err = install(
            &digest_pin("2026.07.0", &manifest_digest(&f.older)),
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect_err("a status of another line says nothing about this one");
        assert!(
            matches!(err, InstallError::RollbackConsentRefused { .. }),
            "{err}"
        );
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn a_cached_line_status_consents_when_the_source_carries_none() {
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let line: crate::layer::Line = "2026.07".parse().unwrap();
        let envelope = status_for("2026.07", None, &[], &f.sk);
        let doc = crate::linestatus::LineStatus::verify_and_parse(
            &envelope,
            &crate::keyroles::test_support::rt(&f.pk),
        )
        .unwrap();
        crate::linestatus::StatusCache::at_root(f.store.root())
            .update(&line, &envelope, &doc)
            .unwrap();
        let outcome = install(
            &digest_pin("2026.07.0", &manifest_digest(&f.older)),
            &f.source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect("an offline machine that cached a verified status may consent");
        assert!(outcome.digest_consent.is_some());
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn a_registry_replaying_an_older_status_cannot_undo_a_cached_yank() {
        // The attacker REQ-ROLLBACK-001 exists for controls the registry. A
        // yank issued at status #2 is cached here; the registry then serves
        // the validly-signed status #1 from before the yank. Consent must
        // follow the NEWER signed word, or a replay re-enables a yanked layer.
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let line: crate::layer::Line = "2026.07".parse().unwrap();
        let yank = status_numbered(2, "2026.07", None, &[("2026.07.0", "bad")], &f.sk);
        let doc = crate::linestatus::LineStatus::verify_and_parse(
            &yank,
            &crate::keyroles::test_support::rt(&f.pk),
        )
        .unwrap();
        crate::linestatus::StatusCache::at_root(f.store.root())
            .update(&line, &yank, &doc)
            .unwrap();
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let source = source.with_line_status(&status_numbered(1, "2026.07", None, &[], &f.sk));
        let err = install(
            &digest_pin("2026.07.0", &manifest_digest(&f.older)),
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect_err("an older served status must not outrank the cached yank");
        assert!(err.to_string().contains("YANKED"), "{err}");
        assert!(f.store.get(&manifest_digest(&f.older)).unwrap().is_none());
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn a_signed_floor_is_not_overridden_by_a_digest() {
        // The line-status's `min-counter` is the line's own statement that no
        // layer below it is acceptable. Consent is the line standing behind a
        // layer; a floor above it says the line does not.
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let mut doc = crate::linestatus::LineStatus::verify_and_parse(
            &status_for("2026.07", None, &[], &f.sk),
            &crate::keyroles::test_support::rt(&f.pk),
        )
        .unwrap();
        doc.min_counter = Some(2);
        let envelope = doc.sign(&f.sk, "root-1").unwrap().as_bytes().to_vec();
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let source = source.with_line_status(&envelope);
        let err = install(
            &digest_pin("2026.07.0", &manifest_digest(&f.older)),
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect_err("a counter below the signed floor stays refused");
        assert!(err.to_string().contains("floor"), "{err}");
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn a_layer_exactly_at_the_signed_floor_still_consents() {
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let mut doc = crate::linestatus::LineStatus::verify_and_parse(
            &status_for("2026.07", None, &[], &f.sk),
            &crate::keyroles::test_support::rt(&f.pk),
        )
        .unwrap();
        doc.min_counter = Some(1); // the older layer presents counter 1
        let envelope = doc.sign(&f.sk, "root-1").unwrap().as_bytes().to_vec();
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let source = source.with_line_status(&envelope);
        let outcome = install(
            &digest_pin("2026.07.0", &manifest_digest(&f.older)),
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect("a floor AT the layer's counter does not exclude it");
        assert!(outcome.digest_consent.is_some());
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn verifys_offline_judgment_reads_the_cache_and_names_why() {
        // `varve verify` calls this with no source; it must agree with install.
        let f = consent_fixture();
        let older = LayerManifest::parse(&f.older).unwrap();
        let now = "2026-08-07T00:00:00Z";
        let none = cached_consent_why_not(
            &older,
            f.store.root(),
            &crate::keyroles::test_support::rt(&f.pk),
            now,
        )
        .expect("nothing cached is not consent");
        assert!(
            none.contains("none is available for line 2026.07"),
            "{none}"
        );

        let line: crate::layer::Line = "2026.07".parse().unwrap();
        let cache = crate::linestatus::StatusCache::at_root(f.store.root());
        let ok = status_numbered(1, "2026.07", None, &[], &f.sk);
        let doc = crate::linestatus::LineStatus::verify_and_parse(
            &ok,
            &crate::keyroles::test_support::rt(&f.pk),
        )
        .unwrap();
        cache.update(&line, &ok, &doc).unwrap();
        assert_eq!(
            cached_consent_why_not(
                &older,
                f.store.root(),
                &crate::keyroles::test_support::rt(&f.pk),
                now
            ),
            None
        );

        let yank = status_numbered(2, "2026.07", None, &[("2026.07.0", "bad")], &f.sk);
        let doc = crate::linestatus::LineStatus::verify_and_parse(
            &yank,
            &crate::keyroles::test_support::rt(&f.pk),
        )
        .unwrap();
        cache.update(&line, &yank, &doc).unwrap();
        let why = cached_consent_why_not(
            &older,
            f.store.root(),
            &crate::keyroles::test_support::rt(&f.pk),
            now,
        )
        .expect("a cached yank refuses");
        assert!(why.contains("YANKED") && why.contains("bad"), "{why}");
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn a_newer_served_status_outranks_an_older_cached_one() {
        // The other direction: a cached yank later LIFTED by a newer status
        // the registry serves. The newer word wins here too.
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let line: crate::layer::Line = "2026.07".parse().unwrap();
        let yank = status_numbered(1, "2026.07", None, &[("2026.07.0", "bad")], &f.sk);
        let doc = crate::linestatus::LineStatus::verify_and_parse(
            &yank,
            &crate::keyroles::test_support::rt(&f.pk),
        )
        .unwrap();
        crate::linestatus::StatusCache::at_root(f.store.root())
            .update(&line, &yank, &doc)
            .unwrap();
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let source = source.with_line_status(&status_numbered(2, "2026.07", None, &[], &f.sk));
        let outcome = install(
            &digest_pin("2026.07.0", &manifest_digest(&f.older)),
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect("a newer signed status that lifts the yank consents");
        assert!(outcome.digest_consent.is_some());
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn a_cached_status_that_yanks_the_layer_refuses_offline() {
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let line: crate::layer::Line = "2026.07".parse().unwrap();
        let envelope = status_for("2026.07", None, &[("2026.07.0", "bad")], &f.sk);
        let doc = crate::linestatus::LineStatus::verify_and_parse(
            &envelope,
            &crate::keyroles::test_support::rt(&f.pk),
        )
        .unwrap();
        crate::linestatus::StatusCache::at_root(f.store.root())
            .update(&line, &envelope, &doc)
            .unwrap();
        let err = install(
            &digest_pin("2026.07.0", &manifest_digest(&f.older)),
            &f.source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect_err("the cached yank binds");
        assert!(err.to_string().contains("YANKED"), "{err}");
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn a_pin_naming_one_layer_with_anothers_digest_is_refused_not_consented() {
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let source = source.with_line_status(&status_for("2026.07", None, &[], &f.sk));
        // Names 2026.07.0 but carries the digest of 2026.07.1.
        let err = install(
            &digest_pin("2026.07.0", &manifest_digest(&f.newer)),
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect_err("a digest that is not the named layer's is refused");
        assert!(matches!(err, InstallError::LayerMismatch { .. }), "{err}");
        // And a digest the source cannot match against its own bytes.
        let wrong = format!("sha256:{}", "ab".repeat(32));
        assert!(
            install(
                &digest_pin("2026.07.0", &wrong),
                &source,
                &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
                &f.store,
                &mut f.marks,
                &policy(),
            )
            .is_err()
        );
        assert_eq!(f.marks.mark(&"2026.07".parse().unwrap()), Some(2));
    }

    // rivet: verifies REQ-OVERRIDE-001
    #[test]
    fn a_check_on_the_verified_manifest_refuses_before_anything_is_laid_down_or_marked() {
        // An override's refusals that need the source layer's manifest run on
        // the VERIFIED manifest, before payloads or the high-water mark move
        // (REQ-OVERRIDE-001, the review's M4).
        let mut f = consent_fixture();
        let digest = manifest_digest(&f.newer);
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let seen = std::cell::RefCell::new(None);
        let err = install_by_digest_checked(
            &digest,
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
            DigestRole::Primary,
            &|m: &LayerManifest| {
                *seen.borrow_mut() = Some(m.layer.to_string());
                Err("no synth here".to_string())
            },
        )
        .unwrap_err();
        assert_eq!(
            seen.borrow().as_deref(),
            Some("2026.07.1"),
            "the check saw it"
        );
        assert!(
            matches!(&err, InstallError::Refused { digest: d, why } if *d == digest && why == "no synth here"),
            "{err}"
        );
        assert!(err.to_string().contains("no synth here"), "{err}");
        assert!(!err.fails_over(), "a verdict on verified bytes is terminal");
        assert!(f.store.get(&digest).unwrap().is_none(), "nothing laid down");
        assert_eq!(f.marks.mark(&"2026.07".parse().unwrap()), None, "no mark");
        // A check that passes installs exactly as before.
        install_by_digest_checked(
            &digest,
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
            DigestRole::Primary,
            &|_: &LayerManifest| Ok(()),
        )
        .unwrap();
        assert!(f.store.get(&digest).unwrap().is_some());
        assert_eq!(f.marks.mark(&"2026.07".parse().unwrap()), Some(2));
    }

    /// A source whose `fetch_manifest` answers from a script: one answer per
    /// call, the last repeated. Blobs come from `inner`.
    struct Scripted {
        inner: MemorySource,
        answers: Vec<Vec<u8>>,
        calls: std::cell::Cell<usize>,
    }
    impl LayerSource for Scripted {
        fn fetch_manifest(&self, _layer: &LayerRef) -> Result<Vec<u8>, SourceError> {
            let n = self.calls.get();
            self.calls.set(n + 1);
            Ok(self.answers[n.min(self.answers.len() - 1)].clone())
        }
        fn fetch_blob(&self, digest: &str) -> Result<Vec<u8>, SourceError> {
            self.inner.fetch_blob(digest)
        }
    }

    // rivet: verifies REQ-OVERRIDE-001, REQ-MIRROR-002
    #[test]
    fn a_substituted_layer_under_a_digest_fails_over_and_is_never_checked() {
        // The source answers the digest of 2026.07.1 with the validly signed
        // 2026.07.0. That is a substitution, not a fault of the pin: it must
        // be a fail-over DigestMismatch, decided before `check` sees anything,
        // so a mirror holding the right bytes is asked next.
        let mut f = consent_fixture();
        let pk = f.pk.clone();
        let wanted = manifest_digest(&f.newer);
        let honest = std::mem::replace(&mut f.source, MemorySource::new());
        // History for the line, so a mirror may answer.
        install(
            &pin("2026.07.0"),
            &honest,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .unwrap();
        let substituting = Scripted {
            inner: MemorySource::new(),
            answers: vec![f.older.clone()],
            calls: std::cell::Cell::new(0),
        };
        let checked = std::cell::Cell::new(false);
        let check = |_: &LayerManifest| {
            checked.set(true);
            Err("the override names another layer".to_string())
        };
        let err = install_by_digest_checked(
            &wanted,
            &substituting,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&pk)),
            &f.store,
            &mut f.marks,
            &policy(),
            DigestRole::Primary,
            &check,
        )
        .unwrap_err();
        assert!(matches!(err, InstallError::DigestMismatch { .. }), "{err}");
        assert!(err.fails_over(), "a substitution is the source's fault");
        assert!(!checked.get(), "the check never sees substituted bytes");
        // The mirror holding the right bytes is then asked, and installs.
        let line: crate::layer::Line = "2026.07".parse().unwrap();
        install_by_digest_checked(
            &wanted,
            &honest,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&pk)),
            &f.store,
            &mut f.marks,
            &policy(),
            DigestRole::Mirror {
                expected_line: Ok(&line),
            },
            &|_: &LayerManifest| Ok(()),
        )
        .expect("the mirror's right bytes install");
        assert!(f.store.get(&wanted).unwrap().is_some());
    }

    // rivet: verifies REQ-OVERRIDE-001
    #[test]
    fn the_bytes_that_were_checked_are_the_bytes_laid_down_one_fetch_only() {
        // A source that answers the right manifest first and another, validly
        // signed one after. With a second fetch, the checked bytes and the
        // laid-down bytes could differ; with one, they cannot.
        let mut f = consent_fixture();
        let pk = f.pk.clone();
        let wanted = manifest_digest(&f.newer);
        let honest = std::mem::replace(&mut f.source, MemorySource::new());
        let fickle = Scripted {
            inner: honest,
            answers: vec![f.newer.clone(), f.older.clone()],
            calls: std::cell::Cell::new(0),
        };
        let seen = std::cell::RefCell::new(Vec::new());
        let outcome = install_by_digest_checked(
            &wanted,
            &fickle,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&pk)),
            &f.store,
            &mut f.marks,
            &policy(),
            DigestRole::Primary,
            &|m: &LayerManifest| {
                seen.borrow_mut().push(m.layer.to_string());
                Ok(())
            },
        )
        .expect("the checked bytes install");
        assert_eq!(fickle.calls.get(), 1, "exactly one manifest fetch");
        assert_eq!(outcome.digest, wanted);
        assert_eq!(*seen.borrow(), ["2026.07.1"]);
        let entry = f.store.get(&wanted).unwrap().unwrap();
        assert_eq!(
            std::fs::read(entry.root.join("layer.json")).unwrap(),
            f.newer
        );
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn a_digest_named_by_a_composition_is_not_consent() {
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let source = std::mem::replace(&mut f.source, MemorySource::new());
        let source = source.with_line_status(&status_for("2026.07", None, &[], &f.sk));
        let err = install_by_digest(
            &manifest_digest(&f.older),
            &source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect_err("an include is a signer's choice, not this project's consent");
        assert!(matches!(err, InstallError::Rollback { .. }), "{err:?}");
    }

    // rivet: verifies REQ-ROLLBACK-002
    #[test]
    fn a_cached_status_filed_under_the_wrong_line_gives_no_consent() {
        let mut f = consent_fixture();
        see_the_newer(&mut f);
        let line: crate::layer::Line = "2026.07".parse().unwrap();
        // Validly signed, but about line 2026.06 — cached under 2026.07.
        let envelope = status_for("2026.06", None, &[], &f.sk);
        let doc = crate::linestatus::LineStatus::verify_and_parse(
            &envelope,
            &crate::keyroles::test_support::rt(&f.pk),
        )
        .unwrap();
        crate::linestatus::StatusCache::at_root(f.store.root())
            .update(&line, &envelope, &doc)
            .unwrap();
        let err = install(
            &digest_pin("2026.07.0", &manifest_digest(&f.older)),
            &f.source,
            &AcceptWithRoot(crate::keyroles::test_support::rt(&f.pk)),
            &f.store,
            &mut f.marks,
            &policy(),
        )
        .expect_err("a status about another line says nothing about this one");
        assert!(err.to_string().contains("covers line 2026.06"), "{err}");
    }
}
