//! Layer manifests, resolution, the core store, and verification wiring.
//!
//! `varve` reads two manifests and must never conflate them:
//!
//! * **the pin** (`varve.toml`) — human-written, checked into a consuming repo,
//!   naming the layer that project is frozen on;
//! * **the layer manifest** — CI-written, signed, immutable, describing exactly
//!   what a layer contains.
//!
//! The pin is a preference; the layer manifest is evidence.
//!
//! # The invariant
//!
//! Where bytes come from is pluggable — a public registry, a private one, an
//! archived core. **Whether they are accepted is not.** Signature and digest
//! verification run against the PulseEngine trust root on every path, and
//! swapping the source must not change any verdict. A source that could
//! influence acceptance would have joined the trusted base.
//!
//! See `docs/manifest-format.md`. Nothing here is implemented yet.

#![forbid(unsafe_code)]

pub mod archive;
pub mod attest;
pub mod attestcarry;
pub mod bazel;
pub mod compose;
pub mod consumer;
pub mod crateexport;
pub mod delta;
pub mod deposit;
pub mod discover;
pub mod docsexport;
pub mod elf;
pub mod exportstamp;
pub mod ingest;
pub mod install;
pub mod keyroles;
pub mod keys;
pub mod kind;
pub mod layer;
pub mod layerspec;
pub mod lineindex;
pub mod linestatus;
pub mod lockpin;
pub mod manifest;
pub mod manifestversions;
pub mod mirror;
pub mod mutationscope;
pub mod net;
pub mod overrides;
pub mod pin;
pub mod platform;
pub mod realm;
pub mod referrers;
pub mod registry;
pub mod resolve;
pub mod reverify;
pub mod rollback;
pub mod runwith;
pub mod sbom;
pub mod sdkexport;
pub mod seed;
pub mod selfverify;
pub mod shadow;
pub mod shellquote;
pub mod shimfallback;
pub mod source;
pub mod store;
pub mod support;
pub mod toolchain;
pub mod update;
pub mod verify;
pub mod vsixexport;
pub mod witclosure;
pub mod witexport;
pub mod zephyrmodule;

pub use archive::{
    ArchiveError, ArchiveOptions, ExportSummary, OciLayoutSource, export as export_archive,
    export_with_options as export_archive_with_options,
};
pub use deposit::{
    DepositError, DepositFileSpec, DepositOptions, DepositOutcome, DepositSpec, DepositTool,
    RunnerSpec, ToolSource, deposit, deposit_with_options, deposit_with_signer, parse_deposit_spec,
};
pub use ingest::{
    ANN_PROOF, ANN_PROOF_ASSERTS, ANN_PROOF_SIGNER, ANN_PROOF_SIGNING_KEY, ANN_SBOM,
    ANN_SBOM_SHA256, IngestProof, UnknownProof,
};
pub use install::{DigestConsent, cached_consent_why_not};
pub use install::{
    DigestRole, InstallError, InstallOutcome, InstallPolicy, ManifestVerifier, OmissionSkipped,
    VerifyError, install, install_by_digest, install_by_digest_checked, install_by_digest_from,
    install_from,
};
pub use kind::{ANN_KIND, PayloadKind, UnknownKind};
pub use layer::{LayerId, LayerIdError, Line};
pub use lineindex::{
    IndexCache, IndexError, IndexPolicy, IndexedLayer, LineIndex,
    attach_envelope_to_layout as attach_index_envelope_to_layout,
    attach_to_layout as attach_index_to_layout, read_from_layout as read_index_from_layout,
};
pub use linestatus::{
    KnownLayers, KnownProblem, LayerStatusReport, LineStatus, LineStatusError, RefCheck, Severity,
    StatusCache, attach_envelope_to_layout as attach_status_envelope_to_layout,
    attach_envelope_to_layout_checked as attach_status_envelope_to_layout_checked,
    attach_to_layout as attach_status_to_layout,
    cache_baseline_from_source as cache_baseline_line_status, known_layers_from_index,
    known_layers_in_layout, known_layers_in_layout_dirs, one_line,
    read_any_from_layout as read_any_status_from_layout,
    read_from_layout as read_status_from_layout,
};
pub use manifest::{LayerManifest, ManifestError};
pub use pin::{
    Channel, DeclaredExportStatus, ExportDecl, ExportEnv, ExportKind, Pin, PinError,
    ShadowDeclaration, ShimOrder, ToolOverride, check_declared_export, classify_shadowing,
    env_lines,
};
pub use platform::host_platform;
pub use realm::{Realm, RealmError, resolve_realm};
pub use referrers::{
    CarriedWork, WouldDestroy, guard as guard_layout, scan as scan_layout_referrers,
};
pub use registry::{RegistryRef, RegistrySource};
pub use resolve::{
    PlatformGap, ResolveError, Resolved, ResolvedOverride, RunnerContract, carried_tool_names,
    installed_for_another_platform, overrides_carried_by_pin, overrides_in_pin, platform_gap,
    resolve,
};
pub use reverify::{
    ReverifyError, VerifyTiming, verify_installed, verify_installed_timed, verify_retained_envelope,
};
pub use rollback::{HighWaterMarks, RollbackError, RollbackVerdict, staleness_warning};
pub use sdkexport::{
    ANN_SDK_PREFIX, Member, MemberBody, Relocation, SdkExportError, SdkExportReport,
    check_destination_fits, export_sdk, relocate_bytes,
};
pub use selfverify::{
    RELEASE_SUMS_PAYLOAD_TYPE, SelfVerifyError, sign_release_sums, sign_release_sums_with,
    verify_release_file,
};
pub use source::{DirSource, LayerRef, LayerSource, MemorySource, SourceError};
pub use store::{InstalledLayer, Store, StoreError, manifest_digest};
pub use verify::{
    FileSigner, LAYER_PAYLOAD_TYPE, PinnedKeyVerifier, RealmSigner, dsse_sign_with,
    generate_root_keypair, sign_layer_manifest, sign_layer_manifest_with,
};
pub use vsixexport::{VsixEntry, VsixExportError, export_vsix};
