//! `varve` — the PulseEngine toolchain layer manager.
//!
//! v0.1 surface: purely local. `which` answers "which binary would actually
//! run here, and from which layer"; `list` shows the layers present in the
//! core. Both are read-only: selection and reporting never mutate the core
//! (REQ-SCOPE-001), and a pin that does not resolve exactly is an error
//! carrying its fix, never a fallback (REQ-PIN-001).

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, bail};
use clap::{FromArgMatches, Parser, Subcommand};
use varve_core::{Pin, RealmSigner, Store, discover, resolve};

mod diff;
mod docs;
mod exit;
mod help;
mod inspect;

use exit::Outcome;

#[derive(Parser)]
#[command(
    name = "varve",
    about = "Pinned, signed, dated toolchain bundles — one layer per release",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show which binary runs here and which layer it comes from.
    Which {
        /// Tool name, e.g. `synth` — or realm-qualified, e.g.
        /// `bytecodealliance/wasm-tools`, to ask about one specific provider
        /// where two realms of the composition ship the same name.
        tool: String,
    },
    /// List the layers in the local core.
    List,
    /// Show every payload a layer carries and where it came from.
    ///
    /// Every payload's name, version, kind and platform, whether varve DISPATCHES
    /// it or merely HOLDS it, and every layer of the composition it came from.
    ///
    /// `list` prints layer ids and `sbom` collapses every non-tool payload to a
    /// CycloneDX `library`; neither answers "what is in here". Offline: the store
    /// already holds the answer, and the layer is re-verified before any of it is
    /// printed.
    Inspect {
        /// Layer to inspect, e.g. `2026.08.0`. Defaults to the resolved pin.
        #[arg(long)]
        layer: Option<String>,
        /// Machine-readable output (see `varve docs inspect` for the shape).
        #[arg(long)]
        json: bool,
    },
    /// Check the signed line index for a newer layer (CI).
    ///
    /// Answered from the realm's SIGNED line index and from nothing else. A
    /// registry's tag listing would answer faster and is refused: a host that
    /// HIDES a layer serves nothing that fails verification, so a listing cannot
    /// tell "there is nothing newer" from "I am not telling you". Where the realm
    /// publishes no index this says so rather than guessing.
    ///
    /// Changes nothing — not the pin, not the store, not the rollback mark.
    Outdated {
        /// Machine-readable result on stdout.
        #[arg(long)]
        json: bool,
    },
    /// Compare two installed layers (CI).
    ///
    /// What changing from one installed layer to another would change. A
    /// transcription, never a judgement: both manifests are signed, and this
    /// states what two trust roots already attested. Offline — both layers must
    /// already be installed, and an absent side is reported as absent rather than
    /// fetched. Nothing here writes to the store or the pin.
    ///
    /// A payload that STOPPED being vouched for is reported as its own finding,
    /// not as a column to scan past: it is the most consequential thing a bump can
    /// carry and no version number shows it.
    Diff {
        /// The layer being moved FROM, e.g. `2026.09.12`.
        from: String,
        /// The layer being moved TO, e.g. `2026.09.15`.
        to: String,
        /// Machine-readable output — the only producer of delta data.
        #[arg(long)]
        json: bool,
    },
    /// Print the exit-code contract a pipeline gates on.
    ///
    /// Every varve command obeys it. Also `varve docs exit-codes`.
    ExitCodes {
        /// Machine-readable: a `codes` array whose entries carry `code`, `name`,
        /// `meaning` and `commands`.
        #[arg(long)]
        json: bool,
    },
    /// Fetch, verify and install the project's pinned layer.
    ///
    /// Resolve this project's pin, fetch, verify against the trust root, and lay
    /// the layer down in the core.
    Install {
        /// Source to fetch from: an OCI registry reference
        /// (`oci://ghcr.io/org/repo`), an oci-layout archive directory, or a
        /// plain `manifests/`+`blobs/` directory. Defaults to the pinned
        /// realm's registry when the pin names one.
        #[arg(long, value_name = "SOURCE")]
        from: Option<String>,
        /// Override the host platform (target triple) — cross-platform
        /// workflows only; the default is this machine.
        #[arg(long, value_name = "TRIPLE")]
        platform: Option<String>,
        /// Do not fetch the layers this one composes: require that every
        /// included layer is already in the store, and refuse naming what is
        /// missing. For an air-gapped or deterministic install, where bytes
        /// arriving from another registry is the thing you are preventing.
        #[arg(long)]
        no_follow_includes: bool,
    },
    /// Re-check the pinned layer offline.
    ///
    /// Checks the retained signature, the signed digest of every entry for the
    /// platform the layer was installed for, every other payload file on disk,
    /// each composed layer, the line's anti-rollback mark, and PATH shadowing.
    /// Files the manifest does not name are NOT checked — see `varve docs verify`.
    Verify {
        /// Verify every installed layer instead of only the pinned one.
        #[arg(long)]
        all: bool,
        /// Also check a project's Cargo lockfile against the pinned layer's
        /// `crate` entries: a package the layer pins must resolve to the same
        /// version and bytes, or verify fails. varve cannot
        /// intercept a build — this is asserted agreement, not dispatch.
        #[arg(long = "lockfile", value_name = "FILE")]
        lockfile: Option<PathBuf>,
        /// Also check a committed export directory against the current pin: its
        /// `.varve-export.json` stamp must name the layer the pin resolves to,
        /// or verify fails. Repeatable; run it in CI so a
        /// stale vendored tree cannot slip through.
        #[arg(long = "export", value_name = "DIR")]
        export: Vec<PathBuf>,
        /// Report where verify spent its time — read, hash, signature,
        /// manifest — on STDERR. Nothing is
        /// checked differently; this only says where the time went, so the
        /// next optimisation is chosen from a measurement rather than a guess.
        #[arg(long)]
        timing: bool,
    },
    /// Export an installed layer as an OCI image layout.
    ///
    /// The directory-shaped layout is the offline artifact of record. It carries
    /// ONE platform's payloads: it exports what this machine installed, and `varve
    /// install` fetches only its own platform's bytes. A mixed air-gapped site
    /// needs one archive per platform, each made on (or installed for) that
    /// platform.
    Archive {
        /// Layer to export, e.g. `2026.07.0`.
        layer: String,
        /// Destination directory for the oci-layout.
        dest: PathBuf,
        /// The platform this core was installed for (target triple) — the one
        /// whose payloads the archive will carry. Defaults to this machine;
        /// pass it when the core was laid down with `varve install --platform`.
        #[arg(long, value_name = "TRIPLE")]
        platform: Option<String>,
        /// Overwrite a destination that already carries referrers, destroying
        /// them. Without this, archiving over a layout
        /// that holds a line-status or attestations is REFUSED.
        #[arg(long)]
        force: bool,
        /// Archive even though this core cached no baseline line-status — the
        /// consumer's `varve status` will then fail for as long as they hold
        /// the archive, and a yank can never reach them.
        #[arg(long)]
        allow_no_status: bool,
    },
    /// Write installed layers to a directory another store reads.
    ///
    /// No network, no registry credential. For a container's store, a CI cache or
    /// a second checkout: seed from the store that already holds the layers, then
    /// name each printed path in the other store's realm as a `mirrors` entry. The
    /// other store verifies every manifest, blob, index and status against ITS
    /// realm's trust root, exactly as from the registry — a seed is transport, not
    /// authority.
    ///
    /// By default the current project's pin and every layer it composes; or one
    /// layer by `--layer` and `--digest`. Shims and anything else holding this
    /// store's absolute paths are not copied.
    Seed {
        /// Absolute directory to write into: new, empty, or a previous seed.
        /// Each layer goes in its own subdirectory, which is one `mirrors`
        /// entry.
        dir: PathBuf,
        /// Seed this installed layer instead of the project's pin (with
        /// `--digest`).
        #[arg(long, value_name = "LAYER", requires = "digest")]
        layer: Option<String>,
        /// The manifest digest (`sha256:<hex>`) of the layer named by
        /// `--layer`.
        #[arg(long, value_name = "DIGEST", requires = "layer")]
        digest: Option<String>,
        /// The platform this store installed for (target triple) — the one
        /// whose payloads the seed carries. Defaults to this machine.
        #[arg(long, value_name = "TRIPLE")]
        platform: Option<String>,
        /// Print the result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run a tool from the pinned layer.
    ///
    /// The layer identity goes into the environment (VARVE_LAYER,
    /// VARVE_LAYER_MANIFEST_DIGEST) so provenance tooling can record which
    /// qualified set produced the output.
    Run {
        /// One-off layer override — runs another installed layer WITHOUT
        /// touching the checked-in pin.
        #[arg(long, value_name = "LAYER")]
        varve: Option<String>,
        /// Run with TOOL at VERSION for this one command:
        /// resolved among layers ALREADY INSTALLED from the pin's realm (never
        /// fetched) and applied as an in-memory `[toolchain.override.TOOL]`,
        /// with every refusal an override has. Nothing persists. Repeatable,
        /// one per tool. The command — a layer tool or any program — runs as a
        /// child with a private shim directory first on PATH, so calls to TOOL
        /// by name from anything it starts get that version too; it sees
        /// `VARVE_WITH` and `VARVE_OVERRIDES`.
        #[arg(long = "with", value_name = "TOOL@VERSION")]
        with: Vec<String>,
        /// Tool and its arguments, after `--`. The tool may be realm-qualified
        /// (`bytecodealliance/wasm-tools`) to reach one specific provider where
        /// two realms of the composition ship the same name. `OsString`, so an
        /// argument that is not valid UTF-8 reaches the tool byte-for-byte
        /// instead of being lossily rewritten (unix arguments are arbitrary
        /// bytes).
        #[arg(trailing_var_arg = true, required = true)]
        tool_and_args: Vec<std::ffi::OsString>,
    },
    /// (CI) Derive the support horizon for a new layer.
    ///
    /// The horizon for a layer issued now, derived from the channel's stated
    /// policy. Derived, not typed: a window a human enters each release is one
    /// that drifts, and the drift is invisible because every value looks
    /// plausible.
    SupportHorizon {
        /// `rolling` or `qualified`.
        #[arg(long)]
        channel: String,
        /// The layer's issued-at, RFC 3339.
        #[arg(long = "issued-at")]
        issued_at: String,
        /// The layer's `layer.toml`. When it composes other layers, the
        /// horizon is capped at the earliest window among them, read from each
        /// include's own realm.
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Promise support past an include's window anyway, for this reason.
        /// The reason is printed beside the date so the decision is on the
        /// record.
        #[arg(long = "past-includes", value_name = "REASON")]
        past_includes: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Create a signing key and its public half.
    ///
    /// The public half is the value a realm pins as `trust-root`. Without this an
    /// organisation cannot stand up its own realm at all: nothing else in varve
    /// emits a public key.
    Keygen {
        /// Where to write the signing key (128 hex characters). Keep it secret.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// Where to write the public half (64 hex characters). Safe to publish;
        /// this is what consumers pin.
        #[arg(long = "pub", value_name = "FILE")]
        public: Option<PathBuf>,
    },
    /// Print the public half of a signing key.
    ///
    /// In exactly the form a realm's `trust-root` accepts. Refuses a key whose
    /// halves disagree.
    Pubkey {
        /// The signing key file.
        key: PathBuf,
    },
    /// (CI) Translate a realm's layer.toml for the assembler.
    ///
    /// This is what lets a realm's contents live in the realm's OWN repository —
    /// bumping a tool becomes a one-line reviewed diff there, not a commit to the
    /// tool that signs it.
    ///
    /// Prints `KEY=value` lines for `$GITHUB_ENV`. It reads no network, writes no
    /// files, and touches no key.
    LayerSpec {
        /// The realm's layer manifest.
        #[arg(long, value_name = "FILE", default_value = "layer.toml")]
        manifest: PathBuf,
        /// Machine-readable output (see `varve docs layer-spec`).
        #[arg(long)]
        json: bool,
    },
    /// (CI) Assemble and sign a layer.
    ///
    /// The only way a layer comes into being. Writes an OCI image layout
    /// directory, the same shape `archive` produces. It does NOT publish: varve
    /// runs no server and pushes nothing, by design. See `varve docs deploy` for
    /// the push.
    Deposit {
        /// Deposit spec file (TOML: layer/channel/counter + [[tool]] with
        /// source provenance). Alternative to the individual flags below.
        #[arg(long, value_name = "FILE", conflicts_with_all = ["layer", "channel", "counter", "tools"])]
        spec: Option<PathBuf>,
        /// Layer identifier, e.g. `2026.08.0`.
        #[arg(long, required_unless_present = "spec")]
        layer: Option<String>,
        /// `qualified` or `rolling`.
        #[arg(long, required_unless_present = "spec")]
        channel: Option<String>,
        /// Monotonic per-line release counter — the depositor owns
        /// monotonicity; clients enforce it.
        #[arg(long, required_unless_present = "spec")]
        counter: Option<u64>,
        /// RFC 3339 issued-at timestamp.
        #[arg(long, value_name = "RFC3339")]
        issued_at: String,
        /// Signing key file: 128 hex characters — a 32-byte ed25519 seed
        /// followed by its 32-byte public key. Mint one with `varve keygen`.
        #[arg(long, value_name = "FILE")]
        key: PathBuf,
        /// Key identifier recorded in the signature. Defaults to the
        /// delegation's entry for this key when `--delegation` is given, else
        /// `varve-root-1`.
        #[arg(long)]
        key_id: Option<String>,
        /// The realm's root-signed delegation (a DSSE envelope, from `varve
        /// sign-delegation`). Given it, this command signs as the role it
        /// belongs to and REFUSES, before signing, a key not delegated to
        /// that role. Without it the command signs exactly
        /// as before: the right setting for a realm declaring no roles.
        #[arg(long, value_name = "FILE")]
        delegation: Option<PathBuf>,
        /// Destination directory for the oci-layout.
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
        /// Tool to include, as `name@version=path`. Repeatable.
        #[arg(long = "tool", value_name = "NAME@VERSION=PATH")]
        tools: Vec<String>,
        /// Machine-readable result on stdout. A pipeline needs the layer's
        /// manifest digest; before this it had to scrape it out of a prose
        /// sentence.
        #[arg(long)]
        json: bool,
        /// Overwrite an `--out` that already carries referrers, destroying
        /// them. Without this, depositing into a used layout is REFUSED
        /// — it used to drop the line-status, line-index
        /// and attestations and report success.
        #[arg(long)]
        force: bool,
    },
    /// Write a Bazel checksum registry from a layer.
    ///
    /// Uses the rules_wasm_component schema and a verified installed layer: every
    /// hash Bazel enforces becomes a transcription from the signed manifest
    /// instead of trust on first use.
    ExportBazel {
        /// Layer to export, e.g. `2026.08.0`. Defaults to the resolved
        /// project pin, so the export tracks the pin.
        #[arg(long)]
        layer: Option<String>,
        /// Output directory for the per-tool JSON registries.
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
    },
    /// Write a Cargo local registry from a layer's crates.
    ///
    /// Materialises the layer's verified `crate` entries plus a
    /// `.cargo/config.toml` source-replacement, so a consumer builds offline
    /// against varve-signed crates.
    ExportCargo {
        /// Layer to export, e.g. `2026.08.0`. Defaults to the resolved
        /// project pin, so the export tracks the pin.
        #[arg(long)]
        layer: Option<String>,
        /// Output directory (holds `registry/` and `.cargo/config.toml`).
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
    },
    /// Write a cargo-vendor directory from a layer's crates.
    ///
    /// Materialises the layer's verified `crate` entries for offline use by bare
    /// Cargo and Corrosion. rules_rust needs BUILD files on top of this tree, which
    /// are not yet emitted.
    ExportCratesVendor {
        /// Layer to export, e.g. `2026.08.0`. Defaults to the resolved
        /// project pin, so the export tracks the pin.
        #[arg(long)]
        layer: Option<String>,
        /// Output directory (holds `vendor/` and `.cargo/config.toml`).
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
    },
    /// Write a Bazel distdir of a layer's crate tarballs.
    ///
    /// For air-gapped rules_rust. Build with a pre-generated crate_universe output
    /// and `bazel build --distdir=<DIR>` (network off): each crate resolves from
    /// varve's verified bytes by sha256.
    ExportBazelDistdir {
        /// Layer to export, e.g. `2026.08.0`. Defaults to the resolved
        /// project pin, so the export tracks the pin.
        #[arg(long)]
        layer: Option<String>,
        /// Output distdir directory.
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
    },
    /// Write a layer's editor extensions as .vsix files.
    ///
    /// Each verified `vsix` entry becomes `publisher.name-version.vsix`, so `code
    /// --install-extension <file>` installs an extension whose bytes varve signed
    /// rather than whatever the marketplace serves today.
    ExportVsix {
        /// Layer to export, e.g. `2026.08.0`. Defaults to the resolved
        /// project pin, so the export tracks the pin.
        #[arg(long)]
        layer: Option<String>,
        /// Output directory for the `.vsix` files.
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
    },
    /// Write a WIT package and its dependencies from a layer.
    ///
    /// A layer carries WIT packages FLAT, one per `namespace:name@version`. This
    /// writes the one you name plus its transitive closure into the layout `wkg`'s
    /// local backend reads — `<ns>/<name>/<version>.wasm` — so the bytes you build
    /// against are the bytes varve verified, copied and not re-encoded.
    ///
    /// Offline. A dependency the layer does not carry is a refusal naming it,
    /// never a partial tree: a tree missing one package fails later, inside
    /// another tool, with an error about an interface.
    ExportWit {
        /// Layer to export from, e.g. `2026.09.0`. Defaults to the resolved
        /// project pin, so the export tracks the pin.
        #[arg(long)]
        layer: Option<String>,
        /// Output directory. This is the `root` a `wkg` local registry points
        /// at.
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
        /// The package to treat as top level, as `namespace:name@version`.
        /// Its dependencies come with it; naming a dependency directly is
        /// legal and exports the smaller closure.
        #[arg(long, value_name = "NS:NAME@VER")]
        package: String,
        /// Print the `wkg` configuration stanza for this tree, under this
        /// registry name. The stanza is printed for you to place; varve does
        /// not edit your tool configuration.
        #[arg(long, value_name = "NAME")]
        registry: Option<String>,
    },
    /// Lay out a layer's Zephyr modules for a build.
    ///
    /// Writes the layer's verified `zephyr-module` payloads and the CMake script
    /// that adds them to `ZEPHYR_EXTRA_MODULES`. Each module lands in
    /// `<out>/<module-name>/`, the tree as stored, and
    /// `<out>/zephyr-extra-modules.cmake` APPENDS them to the list. Use it as
    /// `west build ... -- -C <out>/zephyr-extra-modules.cmake`, or `include()` it
    /// from a plain CMake build. Your `west.yml` is never touched.
    ///
    /// Offline, and no Python: `module.yml` is read in Rust. A module whose
    /// `module.yml` declares a `build: depends` the export does not carry is
    /// refused naming both, and nothing is written.
    ExportZephyrModules {
        /// Layer to export, e.g. `2026.11.0`. Defaults to the resolved project
        /// pin, so the export tracks the pin.
        #[arg(long)]
        layer: Option<String>,
        /// Output directory: holds one directory per module and the CMake
        /// script. Created if absent.
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
        /// Export only this module, by its `module.yml` name or its payload
        /// name. A module it depends on must be exported too, or the export is
        /// refused.
        #[arg(long, value_name = "NAME")]
        select: Option<String>,
    },
    /// Unpack and relocate a layer's SDK into a directory.
    ///
    /// The store keeps the archive exactly as its producer signed it; the usable
    /// tree lives here, with the build-time prefix patched to `--out` the way
    /// Yocto's own `relocate_sdk.py` and `toolchain-shar-relocate.sh` do it.
    ///
    /// An SDK's interpreter path is patched IN PLACE into a fixed-size field, so
    /// it can only move to a path NO LONGER than the one it was built for — a
    /// destination that does not fit is refused BEFORE anything is written.
    ExportSdk {
        /// Layer to export, e.g. `2026.08.0`. Defaults to the resolved
        /// project pin, so the export tracks the pin.
        #[arg(long)]
        layer: Option<String>,
        /// Output directory — the path the tree is RELOCATED to, and therefore
        /// the path patched into its binaries. Must be at most as long as the
        /// prefix the SDK was built for.
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
        /// Which `sdk` payload to export, when the layer carries more than one.
        /// One destination is patched into ONE tree, so a layer with several is
        /// ambiguous rather than a batch.
        #[arg(long, value_name = "NAME")]
        select: Option<String>,
    },
    /// Write a readable copy of a layer's documentation.
    ///
    /// The documentation for the versions this layer pins. The store keeps the
    /// archive exactly as its producer signed it; this writes a readable copy. To
    /// READ without copying anything, use `varve-serve`, which serves straight out
    /// of the verified store.
    ///
    /// With one document the selector is optional: you have already said which
    /// layer you want by pinning it, and naming the document again is asking
    /// twice. With several it is required — opening the wrong document silently is
    /// worse than a question.
    ExportDocs {
        /// Layer to export, e.g. `2026.09.3`. Defaults to the resolved project
        /// pin, so the export tracks the pin.
        #[arg(long)]
        layer: Option<String>,
        /// Output directory.
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
        /// Which document, when the layer carries more than one.
        #[arg(long, value_name = "NAME", conflicts_with = "for_payload")]
        select: Option<String>,
        /// The documentation OF a payload — the document whose signed
        /// `documents` names it, e.g. `--for varve-core` for that crate's rustdoc.
        #[arg(long = "for", value_name = "PAYLOAD")]
        for_payload: Option<String>,
    },
    /// Emit an SBOM from a layer's signed manifest.
    ///
    /// Transcribed from the SIGNED manifest of a verified layer rather than
    /// scanned from disk: every component, version and hash is copied from what
    /// the trust root anchored. Answers "which components are in this product" for
    /// CRA Art. 13(5) due diligence.
    Sbom {
        /// Layer to describe, e.g. `2026.08.0`. Defaults to the resolved pin.
        #[arg(long)]
        layer: Option<String>,
        /// Document format (currently `cyclonedx`).
        #[arg(long, default_value = "cyclonedx")]
        format: String,
        /// Write here instead of stdout.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Show support window, yanks and known problems.
    ///
    /// For the pinned layer, from the newest verified line-status document on
    /// this machine. It does not ask the registry, so the data can be out of
    /// date; every answer names its date.
    ///
    /// EXITS 3 WHEN THE PINNED LAYER IS YANKED — a signed yank exists to stop a
    /// build, so a pipeline gates on the exit code and never on stdout. See `varve
    /// docs exit-codes`.
    ///
    /// Known problems are listed, most severe first. They do not change the
    /// exit code.
    Status {
        /// Ingest a status envelope first: verify, cache (monotonic), then
        /// report. Without it, report from the local cache.
        #[arg(long = "from-file", value_name = "ENVELOPE")]
        from_file: Option<PathBuf>,
        /// Machine-readable report on stdout. The exit code still carries the
        /// verdict; this carries the detail.
        #[arg(long)]
        json: bool,
    },
    /// Write down which binary this build uses for each tool.
    ///
    /// Run it in the job that runs the tools, with that job's PATH. The file
    /// goes to `varve compare-toolchains`. It looks once: run it right before
    /// the tools. It records facts and judges none, so
    /// it exits 0 also for a tool that is not the layer's.
    RecordToolchain {
        /// The project's name, as the comparison will ask for it.
        #[arg(long)]
        project: String,
        /// A tool, or NAME=PATH where the build runs it by path. Repeatable.
        #[arg(long = "tool", value_name = "NAME[=PATH]", required = true)]
        tools: Vec<String>,
        /// Where to write the record.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Do several projects build with one identical toolchain?
    ///
    /// Compares the binaries their builds recorded, by hash. Exits 1 when one
    /// differs, is not the layer's, or could not be determined. Does not check
    /// whether a layer was withdrawn or has known problems.
    CompareToolchains {
        /// A project that must be in the comparison. Repeatable.
        #[arg(long = "project", value_name = "NAME", required = true)]
        projects: Vec<String>,
        /// A tool every project must have recorded. Repeatable.
        #[arg(long = "tool", value_name = "NAME", required = true)]
        tools: Vec<String>,
        /// Accepted differences, each with a reason and an expiry date.
        #[arg(long, value_name = "FILE")]
        exceptions: Option<PathBuf>,
        /// Refuse a record older than this.
        #[arg(long, value_name = "DAYS", default_value_t = 14)]
        max_age_days: i64,
        /// Machine-readable report on stdout.
        #[arg(long)]
        json: bool,
        /// The records.
        #[arg(value_name = "RECORD", required = true)]
        records: Vec<PathBuf>,
    },
    /// (CI) Sign a statement tying an attestation to a layer.
    ///
    /// The statement says "this digest, of this kind, from this producer,
    /// accompanies this layer". varve vouches for the ASSOCIATION and the bytes'
    /// integrity — never for what the producer claimed.
    SignAttestation {
        /// Layer the attestation accompanies. Defaults to the resolved pin.
        #[arg(long)]
        layer: Option<String>,
        /// What the document is: sbom | provenance | audit | vex | qualification.
        #[arg(long)]
        kind: String,
        /// The attestation bytes to bind (carried verbatim, never rewritten).
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
        /// Who produced the underlying claim, e.g. `adacore`, `cargo-vet`.
        #[arg(long, default_value = "varve")]
        producer: String,
        /// Signing key file: 128 hex characters — a 32-byte ed25519 seed
        /// followed by its 32-byte public key. Mint one with `varve keygen`.
        #[arg(long, value_name = "FILE")]
        key: PathBuf,
        /// Key identifier recorded in the signature. Defaults to the
        /// delegation's entry for this key when `--delegation` is given, else
        /// `varve-root-1`.
        #[arg(long)]
        key_id: Option<String>,
        /// The realm's root-signed delegation (a DSSE envelope, from `varve
        /// sign-delegation`). Given it, this command signs as the role it
        /// belongs to and REFUSES, before signing, a key not delegated to
        /// that role. Without it the command signs exactly
        /// as before: the right setting for a realm declaring no roles.
        #[arg(long, value_name = "FILE")]
        delegation: Option<PathBuf>,
        /// Where to write the signed statement.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// (CI) Also ATTACH the statement and the attestation bytes to a
        /// deposit layout as referrer artifacts, so the evidence travels with
        /// the layer through a registry push, an `archive`, and an offline
        /// install. Without this the statement exists and
        /// reaches nobody — the mirror-boundary gap where bandersnatch,
        /// Verdaccio and every github.com-hosted BCR attestation drop the
        /// evidence and no error says so.
        #[arg(long = "attach-to", value_name = "DIR")]
        attach_to: Option<PathBuf>,
        /// Machine-readable result on stdout.
        #[arg(long)]
        json: bool,
    },
    /// Check that an attestation belongs to the pinned layer.
    ///
    /// Verifies the statement against the trust root, then re-hashes the carried
    /// bytes and confirms the layer it names is the one resolved here.
    CheckAttestation {
        /// The signed statement (DSSE envelope) produced by sign-attestation.
        #[arg(long, value_name = "FILE")]
        statement: PathBuf,
        /// The attestation bytes the statement describes.
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
    },
    /// (CI) Validate and sign a line-status document.
    ///
    /// The output is a DSSE envelope.
    SignStatus {
        /// The status document JSON (see docs: line, counter, issued-at,
        /// support-until, yanked, known-problems).
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
        /// Signing key file: 128 hex characters — a 32-byte ed25519 seed
        /// followed by its 32-byte public key. Mint one with `varve keygen`.
        #[arg(long, value_name = "FILE")]
        key: PathBuf,
        /// Key identifier recorded in the signature. Defaults to the
        /// delegation's entry for this key when `--delegation` is given, else
        /// `varve-root-1`.
        #[arg(long)]
        key_id: Option<String>,
        /// The realm's root-signed delegation (a DSSE envelope, from `varve
        /// sign-delegation`). Given it, this command signs as the role it
        /// belongs to and REFUSES, before signing, a key not delegated to
        /// that role. Without it the command signs exactly
        /// as before: the right setting for a realm declaring no roles.
        #[arg(long, value_name = "FILE")]
        delegation: Option<PathBuf>,
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// Machine-readable result on stdout.
        #[arg(long)]
        json: bool,
        /// The realm's signed line-index envelope (from `varve sign-index`).
        /// Without it the `affected` and yank ids can only be checked for
        /// SHAPE, and sign-status says which check it did not perform.
        #[arg(long, value_name = "ENVELOPE")]
        index: Option<PathBuf>,
        /// Directories holding this line's oci-layouts (what `varve deposit
        /// --out` wrote, or a directory of them). The producer's own layers
        /// are the listing that needs no network and no published index —
        /// `signed-index` is false by default. Repeatable.
        #[arg(long = "layouts", value_name = "DIR")]
        layouts: Vec<PathBuf>,
        /// Sign an advisory naming a layer that is not deposited yet.
        #[arg(long)]
        force: bool,
    },
    /// (CI) Validate and sign a line-index document.
    ///
    /// The realm's statement of which layers a line contains. Without one, the
    /// listing a consumer resolves against is the registry's unauthenticated
    /// `/tags/list`, and a host that HIDES a layer is undetectable: every artifact
    /// it does serve still verifies.
    SignIndex {
        /// The index document JSON (line, counter, issued-at, layers[] of
        /// layer/digest/channel/counter). See `varve docs sign-index`.
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
        /// Signing key file: 128 hex characters — a 32-byte ed25519 seed
        /// followed by its 32-byte public key. Mint one with `varve keygen`.
        #[arg(long, value_name = "FILE")]
        key: PathBuf,
        /// Key identifier recorded in the signature. Defaults to the
        /// delegation's entry for this key when `--delegation` is given, else
        /// `varve-root-1`.
        #[arg(long)]
        key_id: Option<String>,
        /// The realm's root-signed delegation (a DSSE envelope, from `varve
        /// sign-delegation`). Given it, this command signs as the role it
        /// belongs to and REFUSES, before signing, a key not delegated to
        /// that role. Without it the command signs exactly
        /// as before: the right setting for a realm declaring no roles.
        #[arg(long, value_name = "FILE")]
        delegation: Option<PathBuf>,
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// Machine-readable result on stdout.
        #[arg(long)]
        json: bool,
    },
    /// (CI) Attach a signed line index to a deposit layout.
    ///
    /// So an offline consumer of a realm declaring `signed-index = true` can
    /// obtain it. On a registry the same envelope is pushed under the
    /// `line-index-<line>` tag — see `varve docs attach-index`.
    AttachIndex {
        /// The oci-layout directory produced by `varve deposit`.
        #[arg(long, value_name = "DIR")]
        layout: PathBuf,
        /// The signed line-index DSSE envelope (from `varve sign-index`).
        #[arg(long, value_name = "ENVELOPE")]
        index: PathBuf,
        /// Machine-readable result on stdout.
        #[arg(long)]
        json: bool,
    },
    /// (CI) Attach a signed line status to a deposit layout.
    ///
    /// Attached as the layout's baseline, so `varve status` works after an offline
    /// install and the registry can carry it.
    AttachStatus {
        /// The oci-layout directory produced by `varve deposit`.
        #[arg(long, value_name = "DIR")]
        layout: PathBuf,
        /// The signed line-status DSSE envelope (from `varve sign-status`).
        #[arg(long, value_name = "ENVELOPE")]
        status: PathBuf,
        /// Machine-readable result on stdout.
        #[arg(long)]
        json: bool,
        /// Attach an advisory naming a layer this line does not (yet) have.
        /// Without this the attach is REFUSED, because an advisory whose
        /// `affected` id names nothing can never fire.
        #[arg(long)]
        force: bool,
        /// The realm's delegation. In a realm that declares key roles a deposit
        /// publishes NO baseline line-status (the status role is not the
        /// depositor's), so given this the attach is REFUSED.
        #[arg(long, value_name = "FILE")]
        delegation: Option<PathBuf>,
    },
    /// Manage the shims that dispatch tools from PATH.
    ///
    /// Shims are thin dispatchers that resolve the pin from the invocation's
    /// working directory and exec — switching projects is cd.
    #[command(subcommand)]
    Shim(ShimCmd),
    /// Print shell code that puts the shims on PATH.
    ///
    /// Idempotent. Setup is one line: `eval "$(varve env)"` — or source the env
    /// file `shim install` writes. Never hand-edit PATH.
    Env {
        /// Shell dialect: sh (default, works for bash/zsh) or fish.
        #[arg(long, default_value = "sh")]
        shell: String,
    },
    /// Print shell completion scripts (zsh, bash, fish, ...).
    Completions { shell: clap_complete::Shell },
    /// (offline) Sign a realm's key delegation with its root key.
    ///
    /// The one document the root signs in a realm that declares key roles. The
    /// input names the root and the keys allowed to sign for each role; the output
    /// is the DSSE envelope a realm's `delegation-file` points at. The result is
    /// read back through the same check a consumer runs, and a delegation it would
    /// refuse is not written.
    SignDelegation {
        /// The delegation document JSON: `realm-root` (hex), `counter`,
        /// `issued-at`, and `roles` with `layer` and/or `status`, each
        /// `{ threshold, keys: [{ key, keyid? }] }`.
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
        /// The realm ROOT signing key file (128 hex characters). Its public
        /// half must be the document's `realm-root`.
        #[arg(long, value_name = "FILE")]
        key: PathBuf,
        /// Key identifier recorded in the signature.
        #[arg(long, default_value = "varve-root-1")]
        key_id: String,
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// Machine-readable result on stdout.
        #[arg(long)]
        json: bool,
    },
    /// (CI) Sign a release SHA256SUMS.txt for self-verify.
    ///
    /// The output is the DSSE envelope `self-verify` consumes.
    SignSums {
        #[arg(long, value_name = "FILE")]
        sums: PathBuf,
        /// Signing key file: 128 hex characters — a 32-byte ed25519 seed
        /// followed by its 32-byte public key. Mint one with `varve keygen`.
        #[arg(long, value_name = "FILE")]
        key: PathBuf,
        /// Key identifier recorded in the signature. Defaults to the
        /// delegation's entry for this key when `--delegation` is given, else
        /// `varve-root-1`.
        #[arg(long)]
        key_id: Option<String>,
        /// The realm's root-signed delegation (a DSSE envelope, from `varve
        /// sign-delegation`). Given it, this command signs as the role it
        /// belongs to and REFUSES, before signing, a key not delegated to
        /// that role. Without it the command signs exactly
        /// as before: the right setting for a realm declaring no roles.
        #[arg(long, value_name = "FILE")]
        delegation: Option<PathBuf>,
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// Machine-readable result on stdout.
        #[arg(long)]
        json: bool,
    },
    /// Update varve itself, verified by the running binary.
    ///
    /// Checks the latest release, verifies it with the RUNNING binary against the
    /// trust root (old verifies new), and replaces it atomically. Explicit act
    /// only — varve never phones home.
    SelfUpdate {
        /// Report what is available without changing anything.
        #[arg(long)]
        check: bool,
        /// Install destination (default: the running binary).
        #[arg(long, value_name = "PATH")]
        to: Option<PathBuf>,
    },
    /// Verify a varve release file against its signed sums.
    ///
    /// The tool that gates the toolchain clearing its own gate.
    SelfVerify {
        /// The release file to check (e.g. a downloaded varve tar.gz).
        #[arg(long, value_name = "FILE")]
        archive: PathBuf,
        /// The SHA256SUMS.txt.dsse.json envelope from the same release.
        #[arg(long, value_name = "FILE")]
        envelope: PathBuf,
    },
    /// Show the embedded documentation (offline).
    ///
    /// `varve docs` lists topics; `varve docs <topic>` shows one; `varve docs
    /// check --coverage` asserts every subcommand is documented.
    Docs {
        /// A topic slug to show, or `check` to run the coverage invariant.
        topic: Option<String>,
        /// List all topics.
        #[arg(long)]
        list: bool,
        /// Search across all topics.
        #[arg(long, value_name = "QUERY")]
        grep: Option<String>,
        /// (check) Report subcommands lacking a documented topic.
        #[arg(long)]
        coverage: bool,
        /// (check --coverage) Exit non-zero if any subcommand is undocumented.
        #[arg(long)]
        strict: bool,
        /// Output format: `text` (default) or `json` for machine queries —
        /// applies to the topic list and to a single `varve docs <topic>`.
        #[arg(long, value_name = "FMT", default_value = "text")]
        format: String,
    },
}

#[derive(Subcommand)]
enum ShimCmd {
    /// Write shims for the pinned layer's tools into the shim directory
    /// (`$VARVE_ROOT/shims`). Add that directory to PATH once; each shim
    /// re-resolves the pin on every invocation, exactly like `varve run`.
    Install {
        /// Additional tool names to shim beyond the pinned layer's tools.
        #[arg(long = "tool", value_name = "NAME")]
        extra_tools: Vec<String>,
    },
}

/// The one place a varve process turns an answer into an exit status
/// (REQ-CIGATE-001). Every code comes from `exit::Outcome`, which is also what
/// `varve exit-codes` prints and what the `exit-codes` docs topic is generated
/// from — so the contract cannot be documented in one place and implemented in
/// another.
fn main() -> ExitCode {
    match run() {
        Ok(outcome) => ExitCode::from(outcome.code()),
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(Outcome::Error.code())
        }
    }
}

/// The tool this process was invoked AS, if it is not varve itself
/// (REQ-SHIM-002 — the rustup pattern). A shim is a link to this very binary,
/// so `argv[0]` carries the tool name and no shell ever runs.
///
/// `argv[0]` is caller-controlled, so it is validated here rather than trusted:
/// only the file name is considered, it must be non-empty, must not be a path
/// traversal, and must contain no separators. Even then it merely NAMES a tool;
/// dispatch still resolves the pin and can only reach tools that layer exposes.
fn dispatch_tool_name(argv0: Option<&std::ffi::OsStr>) -> Option<String> {
    let raw = argv0?;
    let name = std::path::Path::new(raw).file_name()?.to_str()?;
    let name = name.strip_suffix(".exe").unwrap_or(name);
    if name.is_empty() || name == "varve" || name == ".." || name == "." {
        return None;
    }
    if name.contains('/') || name.contains('\\') {
        return None;
    }
    Some(name.to_string())
}

fn run() -> anyhow::Result<Outcome> {
    // A private shim (`#!<varve> --varve-with-shim`) and the gate of a
    // (checked FIRST: whatever name the binary runs under — `varve-0.48.0`
    // behind a `varve` symlink — a marker means what it says)
    // `varve run --with` are this binary run again with a marker first
    // (REQ-RUNWITH-001). Neither goes through the CLI parser, and neither
    // takes the environment's word for what to run.
    let rest: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let argv0 = std::env::args_os().next().map(std::path::PathBuf::from);
    if rest
        .first()
        .is_some_and(|a| a == varve_core::runwith::SHIM_MARKER)
        && argv0
            .as_deref()
            .is_some_and(varve_core::runwith::is_interpreter_path)
    {
        return run_marked_shim(&rest[1..]).map(|()| Outcome::Ok);
    }
    if rest
        .first()
        .is_some_and(|a| a == varve_core::runwith::GATE_MARKER)
        && argv0.as_deref().is_some_and(is_this_binary)
    {
        run_gate(&rest[1..]);
    }
    // Invoked under another name? Then this binary IS the shim: dispatch.
    let mut args = std::env::args_os();
    let argv0 = args.next();
    if let Some(tool) = dispatch_tool_name(argv0.as_deref()) {
        let store = Store::at(store_root()?);
        // Arguments pass through as OsString: a shim must hand the tool the
        // exact bytes the caller typed, and unix arguments are arbitrary bytes.
        let rest: Vec<std::ffi::OsString> = args.collect();
        // Say WHY this ran as a shim. Under any name but `varve` this binary
        // is the shim for a tool of that name — so a copy installed as
        // `varve-bin` turned `varve-bin outdated` into "run the tool
        // varve-bin", and the only thing it said was "layer … is not
        // installed" (covalent-layers, 2026-10-14). True, and no help.
        run_tool(&store, None, &tool, &rest, true).with_context(|| {
            let hint = if tool.starts_with("varve") {
                " If you meant varve itself, name the binary 'varve'."
            } else {
                ""
            };
            format!(
                "invoked as '{tool}', so this ran as the shim for a tool named '{tool}' \
                 (varve is the CLI only when invoked as 'varve').{hint}"
            )
        })?;
        return Ok(Outcome::Ok);
    }
    // Parsed through `help::command()`, which groups the subcommands in
    // --help; the arguments themselves are the derived ones.
    let cli = Cli::from_arg_matches(&help::command().get_matches()).unwrap_or_else(|e| e.exit());
    let store = Store::at(store_root()?);
    // Two commands report a VERDICT rather than merely succeeding or failing —
    // a yanked layer and an empty search are ANSWERS, and their exit code is
    // the answer (REQ-CIGATE-001). They write it here; every other command
    // succeeds as `Ok` or fails as `Error`.
    let mut outcome = Outcome::Ok;
    match cli.command {
        Cmd::Which { tool } => which(&store, &tool),
        Cmd::List => list(&store),
        Cmd::Install {
            from,
            platform,
            no_follow_includes,
        } => install(&store, from.as_deref(), platform, !no_follow_includes),
        Cmd::Verify {
            all,
            export,
            lockfile,
            timing,
        } => verify(&store, all, &export, lockfile.as_deref(), timing),
        Cmd::Archive {
            layer,
            dest,
            platform,
            force,
            allow_no_status,
        } => archive(&store, &layer, &dest, platform, force, allow_no_status),
        Cmd::Seed {
            dir,
            layer,
            digest,
            platform,
            json,
        } => seed(
            &store,
            &dir,
            layer.as_deref().zip(digest.as_deref()),
            platform,
            json,
        ),
        Cmd::Run {
            varve,
            with,
            tool_and_args,
        } => {
            let (tool, args) = tool_and_args.split_first().context(
                "no tool named — usage: varve run [--varve LAYER | --with TOOL@VERSION…] -- \
                 <tool> [args…]",
            )?;
            let tool = tool
                .to_str()
                .context("tool name must be valid UTF-8 — it names an entry in the layer")?;
            let with = with
                .iter()
                .map(|spec| varve_core::runwith::parse_request(spec))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|why| anyhow::anyhow!(why))?;
            varve_core::runwith::check_distinct(&with).map_err(|why| anyhow::anyhow!(why))?;
            run_tool_with(&store, varve.as_deref(), &with, tool, args)
        }
        Cmd::Deposit {
            spec,
            layer,
            channel,
            counter,
            issued_at,
            key,
            key_id,
            delegation,
            out,
            tools,
            json,
            force,
        } => deposit_cmd(
            spec.as_deref(),
            layer.as_deref(),
            channel.as_deref(),
            counter,
            &issued_at,
            &key,
            key_id.as_deref(),
            delegation.as_deref(),
            &out,
            &tools,
            json,
            force,
        ),
        Cmd::ExportBazel { layer, out } => export_bazel(&store, layer.as_deref(), &out),
        Cmd::ExportCargo { layer, out } => export_cargo(&store, layer.as_deref(), &out),
        Cmd::ExportCratesVendor { layer, out } => {
            export_crates_vendor(&store, layer.as_deref(), &out)
        }
        Cmd::ExportBazelDistdir { layer, out } => {
            export_bazel_distdir(&store, layer.as_deref(), &out)
        }
        Cmd::ExportVsix { layer, out } => export_vsix(&store, layer.as_deref(), &out),
        Cmd::ExportDocs {
            layer,
            out,
            select,
            for_payload,
        } => export_docs(
            &store,
            layer.as_deref(),
            &out,
            select.as_deref(),
            for_payload.as_deref(),
        ),
        Cmd::ExportWit {
            layer,
            out,
            package,
            registry,
        } => export_wit(
            &store,
            layer.as_deref(),
            &out,
            &package,
            registry.as_deref(),
        ),
        Cmd::ExportSdk { layer, out, select } => {
            export_sdk(&store, layer.as_deref(), &out, select.as_deref())
        }
        Cmd::ExportZephyrModules { layer, out, select } => {
            export_zephyr_modules(&store, layer.as_deref(), &out, select.as_deref())
        }
        Cmd::Sbom { layer, format, out } => {
            sbom_cmd(&store, layer.as_deref(), &format, out.as_deref())
        }
        Cmd::RecordToolchain {
            project,
            tools,
            out,
        } => record_toolchain(&store, &project, &tools, &out),
        Cmd::CompareToolchains {
            projects,
            tools,
            exceptions,
            max_age_days,
            json,
            records,
        } => {
            let demand = varve_core::toolchain::Demand {
                projects: &projects,
                tools: &tools,
                today: &today_rfc3339().chars().take(10).collect::<String>(),
                max_age_days,
            };
            compare_toolchains(&records, &demand, exceptions.as_deref(), json)
        }
        Cmd::Status { from_file, json } => {
            status(&store, from_file.as_deref(), json).map(|o| outcome = o)
        }
        Cmd::SignStatus {
            file,
            key,
            key_id,
            delegation,
            out,
            json,
            index,
            layouts,
            force,
        } => sign_status(
            &file,
            &key,
            key_id.as_deref(),
            delegation.as_deref(),
            &out,
            json,
            index.as_deref(),
            &layouts,
            force,
        ),
        Cmd::SupportHorizon {
            channel,
            issued_at,
            manifest,
            past_includes,
            json,
        } => support_horizon(
            &channel,
            &issued_at,
            manifest.as_deref(),
            past_includes.as_deref(),
            json,
        ),
        Cmd::Keygen { out, public } => keygen(&out, public.as_deref()),
        Cmd::Pubkey { key } => pubkey(&key),
        Cmd::LayerSpec { manifest, json } => layer_spec(&manifest, json),
        Cmd::SignAttestation {
            layer,
            kind,
            file,
            producer,
            key,
            key_id,
            delegation,
            out,
            attach_to,
            json,
        } => sign_attestation(
            &store,
            layer.as_deref(),
            &kind,
            &file,
            &producer,
            &key,
            key_id.as_deref(),
            delegation.as_deref(),
            &out,
            attach_to.as_deref(),
            json,
        ),
        Cmd::CheckAttestation { statement, file } => check_attestation(&store, &statement, &file),
        Cmd::AttachStatus {
            layout,
            status,
            json,
            force,
            delegation,
        } => attach_status(&layout, &status, json, force, delegation.as_deref()),
        Cmd::SignIndex {
            file,
            key,
            key_id,
            delegation,
            out,
            json,
        } => sign_index(
            &file,
            &key,
            key_id.as_deref(),
            delegation.as_deref(),
            &out,
            json,
        ),
        Cmd::SignDelegation {
            file,
            key,
            key_id,
            out,
            json,
        } => sign_delegation(&file, &key, &key_id, &out, json),
        Cmd::AttachIndex {
            layout,
            index,
            json,
        } => attach_index(&layout, &index, json),
        Cmd::Shim(ShimCmd::Install { extra_tools }) => shim_install(&store, &extra_tools),
        Cmd::Env { shell } => print_env(&store, &shell),
        Cmd::Completions { shell } => {
            use clap::CommandFactory;
            clap_complete::generate(shell, &mut Cli::command(), "varve", &mut std::io::stdout());
            Ok(())
        }
        Cmd::SignSums {
            sums,
            key,
            key_id,
            delegation,
            out,
            json,
        } => sign_sums(
            &sums,
            &key,
            key_id.as_deref(),
            delegation.as_deref(),
            &out,
            json,
        ),
        Cmd::SelfUpdate { check, to } => self_update(&store, check, to.as_deref()),
        Cmd::SelfVerify { archive, envelope } => self_verify(&store, &archive, &envelope),
        Cmd::Docs {
            topic,
            list,
            grep,
            coverage,
            strict,
            format,
        } => docs_cmd(
            topic.as_deref(),
            list,
            grep.as_deref(),
            coverage,
            strict,
            &format,
        )
        .map(|o| outcome = o),
        Cmd::ExitCodes { json } => {
            if json {
                println!("{}", exit::render_json());
            } else {
                print!("{}", exit::render_text());
            }
            Ok(())
        }
        Cmd::Inspect { layer, json } => inspect::run(&store, layer.as_deref(), json),
        Cmd::Outdated { json } => outdated(&store, json),
        Cmd::Diff { from, to, json } => diff::run(&store, &from, &to, json),
    }?;
    Ok(outcome)
}

/// Report a command's result to whoever asked: the prose a person reads, or
/// the JSON a pipeline parses — never both, because a pipeline reads stdout and
/// two documents on one stream is not a document.
///
/// Every command tagged `(CI)` in `--help` takes `--json` and reports through
/// here (REQ-CIGATE-001). Before this, a pipeline that needed a layer's
/// manifest digest had to scrape it out of an English sentence, and every
/// wording change was a silent breaking change to somebody's CI.
///
/// The shape is a compatibility promise, so it is deliberately flat and
/// self-describing: a `command` field naming the subcommand, then that
/// command's own facts as named scalars. Paths are reported exactly as varve
/// was given them.
fn report(json: bool, human: &str, machine: serde_json::Value) {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&machine).expect("report serialises")
        );
    } else {
        println!("{human}");
    }
}

/// The idempotent sh fragment for a shim dir; the guard keeps repeated
/// evaluation (login shells, nested shells) from stacking PATH entries.
///
/// `shim_dir` is derived from `$VARVE_ROOT` (or `$HOME`), so it is
/// attacker-controlled in exactly the environments that matter — CI, a
/// container, a shared machine. It is quoted LITERALLY (REQ-ENVQUOTE-001):
/// double-quoting it, as this used to, leaves `$`, backticks and `"` live, so
/// a crafted root becomes code the moment `eval "$(varve env)"` runs it.
fn env_script_sh(shim_dir: &std::path::Path) -> String {
    let dir = varve_core::shellquote::quote_sh(&shim_dir.display().to_string());
    format!("case \":$PATH:\" in\n  *:{dir}:*) ;;\n  *) export PATH={dir}:\"$PATH\" ;;\nesac\n")
}

/// `varve env` — the whole environment in one command (REQ-EXPORTDECL-001
/// clause 4), not just the shims.
///
/// A project that declares a sourced export needs TWO things entered, in an
/// order that inverts what the file says: sourcing a script PREPENDS its bin to
/// PATH, so whatever is sourced LAST wins. `varve_core::env_lines` owns that
/// inversion — emitting the declarations in file order would produce exactly
/// the PATH the project said it did not want, and `verify` would then report
/// the shadowing the project had declared away.
///
/// The shims are emitted INLINE rather than as `. "$VARVE_ROOT/env"` because
/// that file is written by `shim install`; the fragment is byte-identical to
/// its contents, so the position — which is the part that matters — is the
/// same either way, and `eval "$(varve env)"` keeps working before any shim
/// has been installed.
fn print_env(store: &Store, shell: &str) -> anyhow::Result<()> {
    let shim_dir = store.root().join("shims");
    let env_file = store.root().join("env");
    // The PIN, not the whole project context: `env` needs the declarations and
    // the directory they are relative to, and nothing else. Reading it through
    // `project_ctx` would make entering an environment depend on the realm
    // resolving — and a realms file that cannot be read would then silently
    // drop the declared SDK, which is the accepted-ignored-and-believed shape
    // clause 4 exists to refuse.
    //
    // Outside a project there is no pin at all: the shims are the whole answer,
    // exactly as before. A pin that EXISTS and does not parse is an error, not
    // a fallback — `eval "$(varve env)"` must not quietly give you half an
    // environment because varve.toml has a typo in it.
    let cwd = std::env::current_dir().context("cannot determine working directory")?;
    let pin = match discover::find_pin(&cwd) {
        Some(_) => Some(load_pin()?),
        None => None,
    };
    let sourced: Vec<&varve_core::ExportDecl> = pin
        .as_ref()
        .map(|(p, _)| p.exports.iter().filter(|d| d.env.is_some()).collect())
        .unwrap_or_default();
    match shell {
        "sh" | "bash" | "zsh" => {
            let Some((pin, root)) = pin.as_ref().filter(|_| !sourced.is_empty()) else {
                print!("{}", env_script_sh(&shim_dir));
                return Ok(());
            };
            let env_file_line = format!(
                ". {}",
                varve_core::shellquote::quote_sh(&env_file.display().to_string())
            );
            for line in varve_core::env_lines(pin, root, Some(&env_file)) {
                // The shims, inline: the sourced scripts must land around this
                // exact position, which is why the line is REPLACED rather than
                // appended somewhere convenient.
                if line == env_file_line {
                    print!("{}", env_script_sh(&shim_dir));
                } else {
                    println!("{line}");
                }
            }
        }
        "fish" => {
            // A sourced export's script is the producer's POSIX sh
            // `environment-setup-*`; fish cannot source it, and printing the
            // shim line alone would hand back an environment that silently
            // lacks the SDK the project declared.
            if let Some(first) = sourced.first() {
                bail!(
                    "this project declares a sourced export ({} at {}), and its environment \
                     script is POSIX sh — fish cannot source it, and emitting only the shim \
                     line would give you an environment missing the very thing varve.toml \
                     declares. Enter it from sh, bash or zsh: `eval \"$(varve env)\"`.",
                    first.kind,
                    first.out
                );
            }
            let dir = varve_core::shellquote::quote_fish(&shim_dir.display().to_string());
            println!("if not contains {dir} $PATH\n    set -gx PATH {dir} $PATH\nend");
        }
        other => bail!("unknown shell '{other}' — supported: sh, bash, zsh, fish"),
    }
    Ok(())
}

fn shim_install(store: &Store, extra_tools: &[String]) -> anyhow::Result<()> {
    // Tool names come from the currently-pinned layer (plus explicit
    // extras); the names are only entry points — every invocation
    // re-resolves the pin (and its realm) from its own working directory,
    // so ONE shim directory serves every realm.
    // Resolving names reads the store, so it needs the same vouching root as
    // dispatch does (REQ-NOPINNOTOOL-001 clause 2; second clean-room review).
    let ctx = dispatch_ctx(store)?;
    let resolved = resolve(&ctx.pin, &ctx.store)?;
    vouch_for_resolved(&ctx, &resolved)?;
    let mut names: Vec<String> = resolved.tools.iter().map(|(n, _)| n.clone()).collect();
    names.extend(extra_tools.iter().cloned());
    names.sort();
    names.dedup();
    if names.contains(&"varve".to_string()) {
        bail!("refusing to shim 'varve' itself — a shim that resolves through itself recurses");
    }

    let varve_exe = std::env::current_exe().context("cannot locate the varve binary")?;
    let shim_dir = store.root().join("shims");
    std::fs::create_dir_all(&shim_dir)
        .with_context(|| format!("cannot create {}", shim_dir.display()))?;
    // A shim IS varve, reached under another name (REQ-SHIM-002): no shell on
    // the dispatch path, and no string handed to a parser. On unix a symlink,
    // so shims keep pointing at whatever varve currently is — `self-update`
    // cannot leave them stale. On Windows, a copy (no symlink guarantee).
    for name in &names {
        let path = shim_dir.join(name);
        // Replace any earlier shim, script or link alike.
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| format!("cannot replace {}", path.display()));
            }
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&varve_exe, &path).with_context(|| {
            format!("cannot link {} -> {}", path.display(), varve_exe.display())
        })?;
        // DD-031: where a shim can only be a COPY, refuse instead of writing
        // one. A copy binds to the varve that existed at install time, and
        // `self-update` replaces the binary without touching shims — so every
        // shim would keep running the old code, forever, with nothing saying
        // so. The pin still resolves the right LAYER, so the tool dispatched
        // is right; what goes stale is varve's own verification and refusal
        // logic, which is the worst part of it to have quietly out of date.
        //
        // The alternatives each cost something the design exists to avoid
        // (a `.cmd` wrapper reintroduces a parser and batch quoting; a
        // hard link is orphaned by the atomic replace; a Windows symlink
        // depends on Developer Mode, so freshness would vary per machine).
        // Choosing between them is varve#197's business; until then this says
        // so out loud rather than half-working.
        #[cfg(not(unix))]
        {
            let _ = &varve_exe;
            anyhow::bail!(
                "`varve shim install` is not available on this platform: a shim here could only \
                 be a COPY of varve, and `varve self-update` would then leave every shim running \
                 the version it was copied from — including its verification and refusal logic — \
                 with nothing reporting it.\n\
                 \n\
                 Use `varve run <tool>` instead: it resolves this project's pin on every \
                 invocation and is never stale.\n\
                 \n\
                 The mechanism that would make shims safe here is undecided on purpose \
                 (DD-031, varve#197) — a refusal you can read beats a shim that is correct today \
                 and wrong after the next update."
            );
        }
    }
    // The sourceable environment, rustup-style: one line in the shell
    // config sets everything up, and re-sourcing never stacks PATH.
    let env_file = store.root().join("env");
    std::fs::write(&env_file, env_script_sh(&shim_dir))
        .with_context(|| format!("cannot write {}", env_file.display()))?;
    // The line a user pastes into their LOGIN config is shell text, so the
    // path is quoted literally — the double quotes this used to print left
    // `$(...)` in VARVE_ROOT live on every login (second v0.43.0 clean-room
    // review; REQ-ENVQUOTE-001's defect in its most persistent place).
    println!(
        "installed {} shim(s) in {} — switching projects is cd\n\nadd ONE line to your shell config:\n  . {}        # or: eval \"$(varve env)\"",
        names.len(),
        shim_dir.display(),
        varve_core::shellquote::quote_sh(&env_file.display().to_string())
    );
    Ok(())
}

/// The identity a signing command signs as (REQ-KEYROLES-001).
///
/// The COMMAND implies the role (`role`); a delegation, when given, is the
/// realm's statement of which keys may play it, and a key it does not delegate
/// to that role is refused here, BEFORE anything is signed or written. The
/// delegation is checked against the root it names (a producer holds no pinned
/// root; a consumer's own pin is what authenticates it). Without a delegation
/// this is exactly today's file-backed key, for a realm declaring no roles.
fn role_signer(
    key: &std::path::Path,
    key_id: Option<&str>,
    delegation: Option<&std::path::Path>,
    role: varve_core::keyroles::Role,
) -> anyhow::Result<varve_core::FileSigner> {
    let hex_key = std::fs::read_to_string(key)
        .with_context(|| format!("cannot read signing key {}", key.display()))?;
    // Refuse a key that cannot produce verifiable signatures BEFORE signing.
    // varve used to accept 64 bytes of entropy here and emit a signed layer no
    // trust root could ever verify, exit 0 (REQ-PRODUCER-001).
    let sk = varve_core::keys::check_keypair(&hex_key, &key.display().to_string())?;
    let mut hint: Option<String> = None;
    if let Some(path) = delegation {
        let bytes = std::fs::read(path)
            .with_context(|| format!("cannot read delegation {}", path.display()))?;
        let d = varve_core::keyroles::Delegation::from_producer_envelope(&bytes)
            .map_err(|e| anyhow::anyhow!("delegation {} refused: {e}", path.display()))?;
        hint = d
            .authorise_signer(role, &sk[32..])
            .map_err(|e| anyhow::anyhow!("{} cannot sign here: {e}", key.display()))?;
    }
    let key_id = key_id.map(str::to_string).or(hint);
    varve_core::FileSigner::new_unchecked(&sk, key_id.as_deref().unwrap_or("varve-root-1"))
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// `varve sign-delegation`: the ROOT role's one act.
fn sign_delegation(
    file: &std::path::Path,
    key: &std::path::Path,
    key_id: &str,
    out: &std::path::Path,
    json: bool,
) -> anyhow::Result<()> {
    let doc = std::fs::read(file)
        .with_context(|| format!("cannot read delegation document {}", file.display()))?;
    let hex_key = std::fs::read_to_string(key)
        .with_context(|| format!("cannot read signing key {}", key.display()))?;
    let sk = varve_core::keys::check_keypair(&hex_key, &key.display().to_string())?;
    let signer =
        varve_core::FileSigner::new_unchecked(&sk, key_id).map_err(|e| anyhow::anyhow!("{e}"))?;
    let envelope = varve_core::keyroles::Delegation::sign(&doc, &signer)?;
    let d = varve_core::keyroles::Delegation::from_producer_envelope(envelope.as_bytes())?;
    std::fs::write(out, envelope)
        .with_context(|| format!("cannot write delegation {}", out.display()))?;
    report(
        json,
        &format!(
            "signed delegation #{} ({}) -> {}",
            d.counter(),
            d.issued_at(),
            out.display()
        ),
        serde_json::json!({
            "command": "sign-delegation",
            "counter": d.counter(),
            "issued_at": d.issued_at(),
            "key_id": key_id,
            "out": out.display().to_string(),
        }),
    );
    Ok(())
}

fn sign_sums(
    sums: &std::path::Path,
    key: &std::path::Path,
    key_id: Option<&str>,
    delegation: Option<&std::path::Path>,
    out: &std::path::Path,
    json: bool,
) -> anyhow::Result<()> {
    let bytes = std::fs::read(sums).with_context(|| format!("cannot read {}", sums.display()))?;
    let signer = role_signer(key, key_id, delegation, varve_core::keyroles::Role::Layer)?;
    let key_id = signer.realm_key_id();
    let key_id = key_id.as_str();
    let envelope = varve_core::selfverify::sign_release_sums_with(&bytes, &signer)?;
    std::fs::write(out, envelope).with_context(|| format!("cannot write {}", out.display()))?;
    report(
        json,
        &format!("signed release sums -> {}", out.display()),
        serde_json::json!({
            "command": "sign-sums",
            "sums": sums.display().to_string(),
            "sums_digest": varve_core::manifest_digest(&bytes),
            "key_id": key_id,
            "out": out.display().to_string(),
        }),
    );
    Ok(())
}

/// `varve status` — and, since v0.28.0, a GATE.
///
/// BREAKING (REQ-CIGATE-001): a yanked layer exits 3, not 0. Signing a yank
/// exists to stop a build; while this command exited 0 the only way to act on
/// one was to grep stdout for the word YANKED, which two personas of a
/// ten-persona audit independently failed to do — and a gate nobody can write
/// is not a gate. The report itself is unchanged and still goes to stdout, so a
/// script that only reads output keeps working; a script that checks `$?` now
/// gets the answer.
/// `println!` into a string: a report is printed in one piece at its end.
macro_rules! outln {
    ($out:expr, $($text:tt)*) => {{
        use std::fmt::Write as _;
        writeln!($out, $($text)*).expect("a string takes text")
    }};
}

/// Print a whole report. A reader that has seen enough and closed the pipe
/// (`varve status | grep -q YANKED`) changes nothing about the answer.
fn print_whole(text: &str) -> anyhow::Result<()> {
    use std::io::Write;
    let mut stdout = std::io::stdout().lock();
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
            Err(e).context("cannot write the report")
        }
        _ => Ok(()),
    }
}

fn status(
    store: &Store,
    from_file: Option<&std::path::Path>,
    json: bool,
) -> anyhow::Result<Outcome> {
    note_live_tree();
    let ctx = project_ctx(store)?;
    let pin = &ctx.pin;
    let trust = ctx_trust(&ctx)?;
    let line = pin.layer.line().clone();
    let cache = varve_core::StatusCache::at_root(ctx.store.root());

    if let Some(path) = from_file {
        let envelope = std::fs::read(path)
            .with_context(|| format!("cannot read status envelope {}", path.display()))?;
        let doc = varve_core::LineStatus::verify_and_parse(&envelope, &trust)?;
        if doc.line != line.to_string() {
            bail!(
                "status document covers line {} but this project pins line {line}",
                doc.line
            );
        }
        cache.update(&line, &envelope, &doc)?;
    }

    let cached = cache
        .load(&line, &trust)
        .with_context(|| format!("withdrawn layers and known problems of line {line}: unknown"))?;
    let Some(doc) = cached else {
        bail!(
            "withdrawn layers and known problems: unknown, no line-status document cached for line {line}.\n\
             \n\
             Line-status carries the support window, known problems, and yank state \
             for the line. `varve install` caches it automatically when the installed \
             layer's oci-layout carries one; otherwise ingest a signed envelope \
             explicitly:\n\
             \n    varve status --from-file <line-status.dsse.json>\n\
             \n\
             Distribution of line-status via the registry is tracked in \
             REQ-STATUS-DIST-001 (pulseengine/varve#34)."
        );
    };
    // Defense in depth: a cached doc is keyed and signed, but assert its own
    // line field agrees with the pin — the same guard the --from-file path
    // applies, so all three cache paths are consistent.
    if doc.line != line.to_string() {
        bail!(
            "cached status document covers line {} but this project pins line {line}",
            doc.line
        );
    }
    let verdict = doc.report_for(&pin.layer);
    let ambient = ambient_report(&ctx);
    // REQ-OVERRIDE-001 clause 3: the overrides the pin declares, from the pin
    // itself — status answers for the pin, and a pin with an override is a
    // MIXED toolchain whether or not its layers are installed yet.
    let overrides: Vec<varve_core::overrides::RecordedOverride> = pin
        .overrides
        .iter()
        .map(|o| varve_core::overrides::RecordedOverride {
            tool: o.tool.clone(),
            layer: o.layer.to_string(),
            digest: o.digest.clone(),
        })
        .collect();
    let mut out = String::new();
    if json {
        outln!(
            out,
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "command": "status",
                "layer": pin.layer.to_string(),
                // Always present (REQ-OVERRIDE-001 clause 3): `pinned` or
                // `mixed`, so a script can tell "pure" from "this varve
                // predates the field". The line-status verdict below is the
                // PINNED layer's; the overrides' layers are named here.
                "state": varve_core::overrides::state(&overrides),
                "identity": varve_core::overrides::identity(&pin.layer.to_string(), &overrides),
                "overrides": overrides,
                "line": line.to_string(),
                "status_counter": doc.counter,
                "yanked": verdict.yanked_reason.is_some(),
                "yanked_reason": verdict.yanked_reason,
                "support_until": verdict.support_until,
                // REQ-SUPPORTUNTIL-001 clause 3: a date alone makes the reader
                // do the arithmetic, and a reader who has to compute whether
                // they are still supported mostly does not.
                "support_standing": support_standing_json(verdict.support_until.as_deref()),
                "known_problems": verdict.problems_total,
                "known_problems_with_workaround": verdict.problems_with_workaround,
                // REQ-KPSHOW-001: the count says a layer has a problem; only
                // the text says whether it is the reader's. Every key is
                // always present, null where the document says nothing. The
                // text is the document's, line breaks included.
                "problems": verdict.problems.iter().map(|kp| serde_json::json!({
                    "id": kp.id,
                    "title": kp.title,
                    "severity": kp.severity_name(),
                    "detection": kp.detection,
                    "workaround": kp.workaround,
                    "mitigation": kp.mitigation,
                })).collect::<Vec<_>>(),
                // What the answer rests on: nothing found means nothing found
                // in the document of this day.
                "status_issued_at": doc.issued_at,
                // REQ-PASSTHROUGH-001 clause 4: always present, so a script
                // can tell "none allowed" from "this varve predates the field".
                "ambient_tools": ambient.json,
                "exit_code": if verdict.yanked_reason.is_some() {
                    Outcome::Yanked.code()
                } else {
                    Outcome::Ok.code()
                },
            }))
            .expect("status report serialises")
        );
    } else {
        if overrides.is_empty() {
            outln!(
                out,
                "layer {} (line {line}, status document #{})",
                pin.layer,
                doc.counter
            );
        } else {
            outln!(
                out,
                "MIXED toolchain {}: layer {} (line {line}, status document #{}) with \
                 overridden tools",
                varve_core::overrides::identity(&pin.layer.to_string(), &overrides),
                pin.layer,
                doc.counter
            );
            for o in &overrides {
                outln!(
                    out,
                    "  override {}: from layer {} {} (this line-status does not cover it)",
                    o.tool,
                    o.layer,
                    o.digest
                );
            }
        }
        let day = varve_core::one_line(&doc.issued_at);
        match &verdict.yanked_reason {
            Some(reason) => outln!(out, "  YANKED: {}", varve_core::one_line(reason)),
            None => outln!(out, "  not yanked in the data on this machine from {day}"),
        }
        match &verdict.support_until {
            Some(until) => match varve_core::support::standing(until, &today_rfc3339()) {
                Ok(st) => outln!(
                    out,
                    "  {}",
                    varve_core::support::advisory(
                        &pin.layer.to_string(),
                        &varve_core::one_line(until),
                        st
                    )
                ),
                // A window that will not parse is a defect in what was signed,
                // and saying so beats printing it as though it meant something.
                Err(e) => outln!(
                    out,
                    "  support window unusable: {}",
                    varve_core::one_line(&e.to_string())
                ),
            },
            None => outln!(out, "  no stated support window"),
        }
        if verdict.problems.is_empty() {
            outln!(
                out,
                "  known problems: none found in the data on this machine from {day}"
            );
        } else {
            outln!(
                out,
                "  known problems found: {}, {} with workarounds (data on this machine from {day})",
                verdict.problems_total,
                verdict.problems_with_workaround
            );
        }
        for line in verdict.problems.iter().flat_map(|kp| kp.lines()) {
            outln!(out, "    {line}");
        }
        for line in ambient.lines {
            outln!(out, "{line}");
        }
    }
    print_whole(&out)?;
    // The verdict IS the exit code (REQ-CIGATE-001). Note it is not an error:
    // stderr stays empty and the report above is complete, because varve
    // answered the question correctly — the answer is just one that stops a
    // build.
    Ok(match verdict.yanked_reason {
        Some(_) => Outcome::Yanked,
        None => Outcome::Ok,
    })
}

fn attach_status(
    layout: &std::path::Path,
    status: &std::path::Path,
    json: bool,
    force: bool,
    delegation: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    // REQ-KEYROLES-001 / DD-041 Q1: in a realm that declares roles the deposit
    // publishes NO baseline line-status — it would have to be signed by the
    // depositor, and the status role is not the depositor's. Status reaches a
    // roles realm only through the registry's status tag, from a human merge.
    if let Some(d) = delegation {
        let bytes =
            std::fs::read(d).with_context(|| format!("cannot read delegation {}", d.display()))?;
        varve_core::keyroles::Delegation::from_producer_envelope(&bytes)
            .map_err(|e| anyhow::anyhow!("delegation {} refused: {e}", d.display()))?;
        bail!(
            "this realm declares key roles ({}): a deposit publishes no baseline line-status, \
             because the status role is not the depositor's. Publish status with `varve \
             sign-status` under the STATUS key instead.",
            d.display()
        );
    }
    let envelope = std::fs::read(status)
        .with_context(|| format!("cannot read status envelope {}", status.display()))?;
    // REQ-ADVISORY-002: where the layout carries a line-index, the `affected`
    // ids are checked against the layers the line actually has. `check.note`
    // says which check ran — and, when no listing was in reach, which one did
    // NOT. Printing it is clause 3: a partial check must not read as a
    // complete one.
    let (line, counter, check) =
        varve_core::attach_status_envelope_to_layout_checked(layout, &envelope, force)?;
    report(
        json,
        &format!(
            "attached baseline line-status #{counter} for line {line} to {}\n  {}",
            layout.display(),
            check.note
        ),
        serde_json::json!({
            "command": "attach-status",
            "line": line.to_string(),
            "counter": counter,
            "layout": layout.display().to_string(),
            "existence_checked": check.existence_checked,
            "note": check.note,
        }),
    );
    Ok(())
}

fn attach_index(
    layout: &std::path::Path,
    index: &std::path::Path,
    json: bool,
) -> anyhow::Result<()> {
    let envelope = std::fs::read(index)
        .with_context(|| format!("cannot read index envelope {}", index.display()))?;
    let (line, counter) = varve_core::attach_index_envelope_to_layout(layout, &envelope)?;
    report(
        json,
        &format!(
            "attached signed line-index #{counter} for line {line} to {}",
            layout.display()
        ),
        serde_json::json!({
            "command": "attach-index",
            "line": line.to_string(),
            "counter": counter,
            "layout": layout.display().to_string(),
        }),
    );
    Ok(())
}

fn sign_index(
    file: &std::path::Path,
    key: &std::path::Path,
    key_id: Option<&str>,
    delegation: Option<&std::path::Path>,
    out: &std::path::Path,
    json: bool,
) -> anyhow::Result<()> {
    let bytes = std::fs::read(file)
        .with_context(|| format!("cannot read index document {}", file.display()))?;
    // Validate through the typed model before signing: an index is the
    // document a consumer refuses installs on the strength of, so CI must not
    // be able to sign a malformed one and discover it at the far end.
    let doc: varve_core::LineIndex =
        serde_json::from_slice(&bytes).context("index document does not match the schema")?;
    // The line must be a real line, not merely a string that round-trips —
    // an index for "twenty twenty six" verifies fine and matches nothing.
    doc.line()?;
    let signer = role_signer(key, key_id, delegation, varve_core::keyroles::Role::Status)?;
    let key_id = signer.realm_key_id();
    let key_id = key_id.as_str();
    let envelope = doc.sign_with(&signer)?;
    std::fs::write(out, envelope)
        .with_context(|| format!("cannot write envelope {}", out.display()))?;
    report(
        json,
        &format!(
            "signed line-index #{} for line {} ({} layer(s)) -> {}",
            doc.counter,
            doc.line,
            doc.layers.len(),
            out.display()
        ),
        serde_json::json!({
            "command": "sign-index",
            "line": doc.line,
            "counter": doc.counter,
            "layers": doc.layers.len(),
            "key_id": key_id,
            "out": out.display().to_string(),
        }),
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sign_status(
    file: &std::path::Path,
    key: &std::path::Path,
    key_id: Option<&str>,
    delegation: Option<&std::path::Path>,
    out: &std::path::Path,
    json: bool,
    index: Option<&std::path::Path>,
    layouts: &[PathBuf],
    force: bool,
) -> anyhow::Result<()> {
    let bytes = std::fs::read(file)
        .with_context(|| format!("cannot read status document {}", file.display()))?;
    // Validate through the typed model before signing: CI must not be able
    // to sign a malformed advisory.
    let doc: varve_core::LineStatus =
        serde_json::from_slice(&bytes).context("status document does not match the schema")?;
    // REQ-SUPPORTUNTIL-001 clauses 1 and 5. `support-until` shipped in v0.5.0,
    // signed, round-tripped and printed by `varve status` — and nothing ever
    // set it, so every published layer carried None while the docs promised a
    // stated window. A capability nobody populates is worse than a missing one:
    // the code, the tests and the docs all imply a guarantee no artifact holds.
    //
    // It was never PARSED either. The field is a String, so "2028-13-45" would
    // have signed cleanly and then been unusable by everything downstream —
    // which is why "warn when the window has passed" was not implementable.
    //
    // Refused here rather than defaulted: a horizon this command invented would
    // be a promise nobody decided to make, signed with the realm's root.
    match doc.support_until.as_deref() {
        None => anyhow::bail!(
            "{} states no support window.\n\n\
             Every published layer must say how long it is supported. A line \
             whose window is absent reads to a consumer as \"no stated support \
             window\" — which is what every layer varve has published so far \
             says, because this field has never once been set.\n\n\
             Derive it from the channel rather than typing one:\n\
             \n    varve support-horizon --channel <rolling|qualified> --issued-at <RFC3339>\n\n\
             then set \"support-until\" in the document.",
            file.display()
        ),
        Some(raw) => {
            // Comparing it with itself is enough to establish it parses.
            varve_core::support::standing(raw, raw).with_context(|| {
                format!("the support window in {} is not usable", file.display())
            })?;
        }
    }
    let signer = role_signer(key, key_id, delegation, varve_core::keyroles::Role::Status)?;
    let key_id = signer.realm_key_id();
    let key_id = key_id.as_str();
    // REQ-ADVISORY-002: a typo in an `affected` layer id used to sign cleanly,
    // and the advisory then never fired for anyone — producer sees success,
    // consumer sees nothing, the yank silently does not exist. Shape is always
    // checked. EXISTENCE is checked only where a listing of the line is in
    // reach, and where it is not, `check.note` says so rather than letting a
    // partial check read as a complete one.
    let known = match index {
        Some(path) => {
            let env = std::fs::read(path)
                .with_context(|| format!("cannot read line-index envelope {}", path.display()))?;
            varve_core::known_layers_from_index(
                &env,
                &varve_core::keyroles::RealmTrust::root_only(&signer.public_key())?,
            )?
        }
        // The producer's own layouts: no network, no published index. This is
        // the path that actually runs for most realms (DD-023 clause 5).
        None if !layouts.is_empty() => varve_core::known_layers_in_layout_dirs(layouts, &doc.line),
        None => varve_core::KnownLayers::unknown(
            "no listing of this line was supplied — pass `--layouts <DIR>` (the directory \
             `varve deposit --out` wrote, or one holding several) to check the `affected` \
             and yank ids against the layers you actually deposited, or `--index \
             <envelope>` if this realm publishes a signed line-index",
        ),
    };
    for kp in &doc.known_problems {
        for line in kp.open_ended_lines() {
            eprintln!(
                "warning: known problem '{}': a line does not end like a sentence, and a reader \
                 that joins lines would run it into the next one: {line}",
                varve_core::one_line(&kp.id)
            );
        }
    }
    let (envelope, check) = doc.sign_against_with(&known, force, &signer)?;
    std::fs::write(out, envelope)
        .with_context(|| format!("cannot write envelope {}", out.display()))?;
    report(
        json,
        &format!(
            "signed line-status #{} for line {} -> {}\n  {}",
            doc.counter,
            doc.line,
            out.display(),
            check.note
        ),
        serde_json::json!({
            "command": "sign-status",
            "line": doc.line,
            "counter": doc.counter,
            "yanked": doc.yanked.keys().collect::<Vec<_>>(),
            "known_problems": doc.known_problems.len(),
            "existence_checked": check.existence_checked,
            "note": check.note,
            "key_id": key_id,
            "out": out.display().to_string(),
        }),
    );
    Ok(())
}

fn self_update(store: &Store, check: bool, to: Option<&std::path::Path>) -> anyhow::Result<()> {
    let current = env!("CARGO_PKG_VERSION");
    // The API endpoint decides AVAILABILITY only; acceptance is the signed
    // sums against the pinned root. Overridable for mirrors and tests.
    let api = std::env::var("VARVE_UPDATE_API").unwrap_or_else(|_| {
        "https://api.github.com/repos/pulseengine/varve/releases/latest".to_string()
    });
    let platform = varve_core::host_platform();
    let dest = match to {
        Some(path) => path.to_path_buf(),
        None => std::env::current_exe().context("cannot locate the running varve binary")?,
    };
    // Decide on ARTIFACT IDENTITY, not the self-reported version string: a
    // binary that mis-reports its own version (varve#38) must not loop forever
    // re-installing identical bytes. resolve_update fetches and verifies the
    // candidate against the trust root, then compares it to what is on disk.
    let on_disk = std::fs::read(&dest).ok();
    // A first cheap check: if the API isn't even newer by version, skip the
    // trust-root requirement entirely so an up-to-date `--check` stays root-free.
    if varve_core::update::check_latest(&api, current, &platform)?.is_none() {
        println!("varve {current} is current");
        return Ok(());
    }
    let trust = trust_here(store).context(
        "self-update needs the trust root to confirm a verified update — set VARVE_TRUST_ROOT \
         or pin a realm",
    )?;
    match varve_core::update::resolve_update(&api, current, &platform, on_disk.as_deref(), &trust)?
    {
        varve_core::update::UpdateDecision::UpToDate => {
            println!("varve {current} is current");
        }
        varve_core::update::UpdateDecision::AlreadyCurrent { latest } => {
            println!(
                "varve is already the latest release bytes ({latest}); the reported version \
                 {current} is stale but the binary is current — nothing to do"
            );
        }
        varve_core::update::UpdateDecision::Available {
            plan,
            binary,
            digest,
        } => {
            if check {
                println!(
                    "varve {current} installed; {} available — run `varve self-update` to install \
                     (verified)",
                    plan.latest
                );
            } else {
                varve_core::update::install_binary(&plan.latest, &binary, &dest)?;
                println!(
                    "varve {current} -> {} installed at {} ({digest})",
                    plan.latest,
                    dest.display()
                );
            }
        }
    }
    Ok(())
}

fn docs_cmd(
    topic: Option<&str>,
    list: bool,
    grep: Option<&str>,
    coverage: bool,
    strict: bool,
    format: &str,
) -> anyhow::Result<Outcome> {
    use clap::CommandFactory;
    let json = match format {
        "text" => false,
        "json" => true,
        other => bail!("unknown --format '{other}' (expected `text` or `json`)"),
    };
    // `varve docs check --coverage` (or --coverage) — the mechanical invariant.
    if coverage || topic == Some("check") {
        let gaps = docs::coverage_gaps(&Cli::command());
        // Subcommand presence is not the whole contract. Two audits found the
        // docs unusable for FILES and TASKS while this check reported green,
        // because a file format is not a subcommand and neither is a task
        // (REQ-DOCS-003).
        let missing_topics = docs::missing_required_topics();
        let bare_topics = docs::topics_without_examples();
        if gaps.is_empty() && missing_topics.is_empty() && bare_topics.is_empty() {
            println!(
                "docs coverage: OK — {} subcommands documented, {} workflow topic(s) present, \
                 {} topic(s) carry a worked example",
                Cli::command().get_subcommands().count(),
                docs::REQUIRED_TOPICS.len(),
                docs::TOPICS_NEEDING_EXAMPLES.len()
            );
            return Ok(Outcome::Ok);
        }
        if !missing_topics.is_empty() {
            eprintln!(
                "docs coverage: {} workflow topic(s) missing — a user cannot do the job \
                 without them:",
                missing_topics.len()
            );
            for m in &missing_topics {
                eprintln!("  {m}");
            }
        }
        if !bare_topics.is_empty() {
            eprintln!(
                "docs coverage: {} topic(s) must SHOW a literal example, not describe one:",
                bare_topics.len()
            );
            for b in &bare_topics {
                eprintln!("  {b}");
            }
        }
        if gaps.is_empty() {
            if strict {
                bail!(
                    "documentation gaps (REQ-DOCS-003): {} missing topic(s), {} without an \
                     example",
                    missing_topics.len(),
                    bare_topics.len()
                );
            }
            return Ok(Outcome::Ok);
        }
        eprintln!("docs coverage: {} subcommand(s) undocumented:", gaps.len());
        for g in &gaps {
            eprintln!("  {g}");
        }
        if strict {
            bail!(
                "undocumented subcommands (REQ-DOCS-001): {}{}",
                gaps.join(", "),
                if missing_topics.is_empty() && bare_topics.is_empty() {
                    String::new()
                } else {
                    format!(
                        " — plus {} missing workflow topic(s) and {} without an example \
                         (REQ-DOCS-003)",
                        missing_topics.len(),
                        bare_topics.len()
                    )
                }
            );
        }
        return Ok(Outcome::Ok);
    }
    if let Some(q) = grep {
        let hits = docs::grep(q);
        // A search that matched nothing EXITS NON-ZERO (REQ-CIGATE-001). It
        // used to print one prose line and exit 0, so a docs check could not
        // gate on the docs — `varve docs --grep "exit code"` returned nothing
        // across all fifty topics, quietly, successfully.
        //
        // It is code 4, not 1: nothing failed. The search ran and the answer is
        // empty, which is a result a pipeline branches on and not an incident
        // it reports.
        if hits.is_empty() {
            if json {
                println!("[]");
            } else {
                println!("no topic matches '{q}'");
            }
            return Ok(Outcome::NoMatch);
        }
        if json {
            let arr: Vec<_> = hits
                .iter()
                .map(|(slug, line)| {
                    serde_json::json!({
                        "slug": slug,
                        "title": docs::find(slug).map(|t| t.title),
                        "line": line,
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&arr).expect("grep hits serialise")
            );
        } else {
            for (slug, line) in hits {
                println!("{slug}: {line}");
            }
        }
        return Ok(Outcome::Ok);
    }
    if list || topic.is_none() {
        if json {
            println!("{}", docs::render_json(None));
        } else {
            print!("{}", docs::render_list());
        }
        return Ok(Outcome::Ok);
    }
    let slug = topic.unwrap();
    match docs::find(slug) {
        Some(_) if json => println!("{}", docs::render_json(Some(slug))),
        Some(t) => println!("{}", t.body.trim_end()),
        None => {
            eprintln!("no topic '{slug}'.\n");
            print!("{}", docs::render_list());
            bail!("unknown topic: {slug}");
        }
    }
    Ok(Outcome::Ok)
}

fn self_verify(
    store: &Store,
    archive: &std::path::Path,
    envelope: &std::path::Path,
) -> anyhow::Result<()> {
    let trust = trust_here(store)?;
    let name = archive
        .file_name()
        .context("archive path has no file name")?
        .to_string_lossy();
    let bytes =
        std::fs::read(archive).with_context(|| format!("cannot read {}", archive.display()))?;
    let env_bytes =
        std::fs::read(envelope).with_context(|| format!("cannot read {}", envelope.display()))?;
    let digest = varve_core::verify_release_file(&name, &bytes, &env_bytes, &trust)?;
    println!("{name} verified against the signed release sums ({digest})");
    Ok(())
}

/// Resolve a `run`/`which` argument to (bare tool name, binary path).
///
/// A BARE argument dispatches through the pin's one choice per name — exactly
/// one entry exists, whatever the composition holds (REQ-REALM2-001 clause 4c).
/// A `realm/tool` argument reaches one specific provider, INCLUDING the one the
/// pin did not choose (clause 4b): "compare our fork against upstream" is a
/// real workflow, and losing the other binary entirely would be a worse answer
/// than the refusal this feature replaces.
fn dispatch_target<'a>(
    resolved: &'a varve_core::Resolved,
    arg: &str,
) -> Option<(&'a str, &'a std::path::Path)> {
    if arg.contains('/') {
        return resolved
            .qualified
            .iter()
            .find(|(provider, _)| provider.qualified().as_deref() == Some(arg))
            .map(|(provider, path)| (provider.tool.as_str(), path.as_path()));
    }
    resolved
        .tools
        .iter()
        .find(|(name, _)| name == arg)
        .map(|(name, path)| (name.as_str(), path.as_path()))
}

/// An address of an overridden tool that does not reach the override — a
/// realm-qualified name for another realm's provider — is refused, naming the
/// override (REQ-OVERRIDE-001). `resolve` maps the pin's own qualified name to
/// the override layer; any other provider of that name would run a binary
/// the pin has overridden.
fn refuse_unreachable_override(resolved: &varve_core::Resolved, arg: &str) -> anyhow::Result<()> {
    if let Some(o) = resolved.override_for(arg)
        && dispatch_target(resolved, arg).is_none()
    {
        bail!(
            "'{arg}' names '{tool}', which this project has overridden: '{tool}' runs from \
             layer {} \
             ({}), and no other provider of it is reachable here. Address it as '{tool}'{}.",
            o.layer.layer,
            o.layer.digest,
            match resolved
                .qualified
                .iter()
                .find(|(p, _)| p.tool == o.tool)
                .and_then(|(p, _)| p.qualified())
            {
                Some(q) => format!(" or '{q}'"),
                None => String::new(),
            },
            tool = o.tool,
        );
    }
    Ok(())
}

/// Every address this pin answers to: the bare names, plus the realm-qualified
/// form of any name more than one layer of the composition provides. An error
/// listing only bare names would hide the very binary clause 4b keeps alive.
fn addressable(resolved: &varve_core::Resolved) -> String {
    let mut names: Vec<String> = resolved.tools.iter().map(|(n, _)| n.clone()).collect();
    let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for (provider, _) in &resolved.qualified {
        *counts.entry(provider.tool.as_str()).or_default() += 1;
    }
    for (provider, _) in &resolved.qualified {
        if counts.get(provider.tool.as_str()).copied().unwrap_or(0) > 1
            && let Some(q) = provider.qualified()
        {
            names.push(q);
        }
    }
    names.sort();
    names.dedup();
    if names.is_empty() {
        "(nothing)".to_string()
    } else {
        names.join(", ")
    }
}

/// The user-level configuration, read from the environment this process was
/// started in (REQ-PASSTHROUGH-001). A file inside the repository is a
/// problem, not a grant; so is one that does not parse.
fn user_passthrough() -> Result<varve_core::shimfallback::UserPassthrough, String> {
    let cwd =
        std::env::current_dir().map_err(|e| format!("cannot determine working directory: {e}"))?;
    varve_core::shimfallback::load(
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
        &cwd,
    )
    .map_err(|p| p.to_string())
}

/// What this session lets a shim run from PATH: `["*"]`, the tool names, or
/// nothing. A configuration that is not in effect (in the repository, invalid)
/// allows nothing, so nothing is recorded for it. Used by `verify`, exports
/// and attestations so all of them say the same thing (clause 4).
fn ambient_policy() -> Vec<String> {
    user_passthrough()
        .map(|p| p.allow.recorded())
        .unwrap_or_default()
}

/// What `varve status` says about passthrough (REQ-PASSTHROUGH-001 clause 4):
/// the same facts as JSON and as text lines.
struct AmbientReport {
    json: serde_json::Value,
    lines: Vec<String>,
}

fn ambient_report(ctx: &ProjectCtx) -> AmbientReport {
    let user = user_passthrough();
    let (allowed, source, problem) = match &user {
        Ok(u) => (u.allow.recorded(), u.source.clone(), None),
        Err(p) => (Vec::new(), None, Some(p.clone())),
    };
    // Which names the layer carries decides which passthroughs are inert: a
    // carried tool is never passed through, whatever the file says.
    // Where that cannot be determined nothing is reported active (fail closed).
    let carried: Option<Vec<String>> = varve_core::resolve(&ctx.pin, &ctx.store)
        .ok()
        .and_then(|r| varve_core::carried_tool_names(&ctx.pin, &r.layer, &ctx.store).ok())
        .map(|names| names.into_iter().collect());
    let shim_dir = ctx.base_root.join("shims");
    let shim_names: Vec<String> = std::fs::read_dir(&shim_dir)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    let me = std::env::current_exe().ok();
    let active = match (&user, &carried) {
        (Ok(u), Some(carried)) => varve_core::shimfallback::active(
            &u.allow,
            carried,
            &shim_names,
            std::env::var_os("PATH").as_deref(),
            &shim_dir,
            me.as_deref(),
            &std::env::current_dir().unwrap_or_default(),
        ),
        _ => Vec::new(),
    };
    let json = serde_json::json!({
        "allowed": allowed,
        "source": source.as_ref().map(|p| p.display().to_string()),
        "problem": problem,
        "active": active.iter().map(|a| serde_json::json!({
            "tool": a.tool,
            "binary": a.binary.as_ref().map(|b| b.display().to_string()),
        })).collect::<Vec<_>>(),
    });
    let mut lines = Vec::new();
    if let Some(p) = &problem {
        lines.push(format!("  shim passthrough is NOT in effect: {p}"));
    }
    if !allowed.is_empty() {
        lines.push(format!(
            "  shim passthrough allowed by {}: {}",
            source
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "the user configuration".to_string()),
            varve_core::shimfallback::describe_allow(&allowed)
        ));
        for a in &active {
            lines.push(match &a.binary {
                Some(b) => format!("    {} runs {} outside the layer", a.tool, b.display()),
                None => format!(
                    "    {}: nothing on PATH answers to this name, so its shim still refuses",
                    a.tool
                ),
            });
        }
    }
    AmbientReport { json, lines }
}

/// The sentence a record of ambient tools reads as, with a leading newline, or
/// nothing when none were allowed. `who` names the session that recorded it.
fn ambient_sentence(recorded: &[String], who: &str) -> String {
    if recorded.is_empty() {
        return String::new();
    }
    format!(
        "\nnote: ambient tools were allowed in {who}: {}. A shim there could run a binary \
         from PATH outside the pinned layer, and varve does not vouch for what such a binary \
         did.",
        varve_core::shimfallback::describe_allow(recorded)
    )
}

/// Replace this process with `cmd` (unix), or run it and exit with its status.
fn launch(mut cmd: std::process::Command, tool: &str) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // exec: varve leaves the picture entirely; the tool IS the process.
        Err(anyhow::Error::from(cmd.exec()).context(format!("failed to exec {tool}")))
    }
    #[cfg(not(unix))]
    {
        let status = cmd
            .status()
            .with_context(|| format!("failed to run {tool}"))?;
        std::process::exit(status.code().unwrap_or(1));
    }
}

/// Set to the tool name in the environment of a passed-through process, with
/// [`PASSTHROUGH_EXE`] naming the binary it was passed through to. Children
/// inherit both, so the pair alone cannot mean "loop": a passed-through `make`
/// that runs `make -C sub` is legitimate nesting. It is a loop only when the
/// process now running IS that binary, i.e. the passthrough landed on a copy
/// of varve.
const PASSTHROUGH_MARK: &str = "VARVE_PASSTHROUGH";
/// The canonical path of the binary a passthrough exec'd.
const PASSTHROUGH_EXE: &str = "VARVE_PASSTHROUGH_EXE";
/// Per-tool count of passthroughs in this chain of processes. The landing
/// check cannot see through a wrapper script that execs a second varve, so
/// every chain is also bounded by [`varve_core::shimfallback::MAX_PASSTHROUGH_HOPS`].
const PASSTHROUGH_HOPS: &str = "VARVE_PASSTHROUGH_HOPS";

/// Whether this process is the binary an earlier passthrough for `tool` ran.
fn passthrough_landed_on_me(tool: &str) -> bool {
    let marked = std::env::var_os(PASSTHROUGH_MARK);
    if marked.as_deref() != Some(std::ffi::OsStr::new(tool)) {
        return false;
    }
    let (Some(recorded), Ok(me)) = (
        std::env::var_os(PASSTHROUGH_EXE),
        std::env::current_exe().and_then(std::fs::canonicalize),
    ) else {
        return false;
    };
    std::path::Path::new(&recorded) == me
}

fn run_tool(
    store: &Store,
    override_layer: Option<&str>,
    tool: &str,
    args: &[std::ffi::OsString],
    via_shim: bool,
) -> anyhow::Result<()> {
    dispatch(
        store,
        override_layer,
        OneCommand::default(),
        tool,
        args,
        via_shim,
    )
}

/// `varve run`, with any `--with` (REQ-RUNWITH-001). A shim never takes one:
/// the pin alone decides what a shim runs.
fn run_tool_with(
    store: &Store,
    override_layer: Option<&str>,
    with: &[varve_core::runwith::WithRequest],
    tool: &str,
    args: &[std::ffi::OsString],
) -> anyhow::Result<()> {
    dispatch(
        store,
        override_layer,
        OneCommand {
            with,
            ..OneCommand::default()
        },
        tool,
        args,
        false,
    )
}

/// A private shim of a running `varve run --with` (REQ-RUNWITH-001): the
/// wrapper in its directory names the directory, so nothing in the
/// environment decides this. Refused once that run has ended. In the project
/// the run resolved, the record must say exactly what its `--with` resolves to
/// against the store now, and is then re-verified by `resolve` as varve.toml's
/// overrides are; the tool is exec'd — no new directory, no child, so a nested
/// call cannot nest. Anywhere else (another project, or none) it does what a
/// regular shim does there, passthrough included, with its own directory left
/// out of the PATH that is searched.
/// Is `argv0` this very binary, named by its own path — as varve spawns its
/// gate (from its canonical path) — and not a symlink to it? A regular shim
/// is such a symlink, so a shim whose first argument happens to be the gate
/// marker is not taken for a gate.
fn is_this_binary(argv0: &std::path::Path) -> bool {
    std::fs::symlink_metadata(argv0).is_ok_and(|m| !m.file_type().is_symlink())
        && std::fs::canonicalize(argv0).ok().is_some()
        && std::fs::canonicalize(argv0).ok()
            == std::env::current_exe()
                .ok()
                .and_then(|e| std::fs::canonicalize(e).ok())
}

/// A wrapper in a private shim directory was run: the kernel handed us its
/// path, which names the directory and the tool. The probe wrapper only
/// proves programs in the directory can run, and exits 0.
fn run_marked_shim(rest: &[std::ffi::OsString]) -> anyhow::Result<()> {
    let (script, args) = rest
        .split_first()
        .context("a private shim is run as its own script")?;
    let script = std::path::Path::new(script);
    let tool = script
        .file_name()
        .and_then(|n| n.to_str())
        .context("a private shim's name is a tool name")?;
    if varve_core::runwith::is_probe(script) {
        return Ok(());
    }
    let dir = std::fs::canonicalize(script.parent().unwrap_or(std::path::Path::new(".")))
        .context("cannot locate the private shim's directory")?;
    let store = Store::at(store_root()?);
    run_private_shim(&store, &dir, tool, args)
}

/// The gate of a `varve run --with` (`runwith::GATE_MARKER`): started by
/// varve BEFORE it installs any signal handler, so it holds varve's
/// inherited signal dispositions. It waits until varve has made, checked and
/// released the private directory, then execs the command with that
/// directory first on PATH. No shell: nothing in the environment can change
/// what runs. If varve is gone first, it exits 125 and runs nothing.
#[cfg(unix)]
fn run_gate(rest: &[std::ffi::OsString]) -> ! {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::process::CommandExt;
    use varve_core::runwith::{self, GateStep};
    let fail = |why: String, code: i32| -> ! {
        eprintln!("varve: {why}");
        std::process::exit(code)
    };
    let (parent, identity, dir, program, args) =
        runwith::parse_gate_args(rest).unwrap_or_else(|why| fail(why, 125));
    // A varve replaced by an upgrade between starting and spawning its gate
    // could pair two builds whose release protocols differ: refused.
    runwith::check_identity(&identity, &runwith::build_identity())
        .unwrap_or_else(|why| fail(why, 125));
    let go = dir.join(runwith::GO_FILE);
    let started = std::time::Instant::now();
    let mut delay = std::time::Duration::from_millis(1);
    loop {
        let now = rustix::process::Pid::as_raw(rustix::process::getppid()) as u32;
        match runwith::gate_step(
            parent,
            now,
            std::fs::symlink_metadata(&go).is_ok(),
            started.elapsed(),
        ) {
            GateStep::Wait => {
                std::thread::sleep(delay);
                delay = (delay * 2).min(std::time::Duration::from_millis(20));
            }
            GateStep::Abandon => std::process::exit(125),
            GateStep::TimedOut => fail(
                format!(
                    "varve did not release {} within {} s — giving up without running the \
                     command",
                    dir.display(),
                    runwith::GATE_DEADLINE.as_secs()
                ),
                125,
            ),
            GateStep::Go => break,
        }
    }
    let uid = rustix::process::getuid().as_raw();
    let (dir_meta, go_meta) = match (
        std::fs::symlink_metadata(&dir),
        std::fs::symlink_metadata(&go),
    ) {
        (Ok(d), Ok(g)) => (d, g),
        _ => fail(
            format!("{} vanished before the command started", dir.display()),
            125,
        ),
    };
    runwith::check_gate_dir(
        &dir,
        dir_meta.file_type().is_dir(),
        dir_meta.uid(),
        dir_meta.permissions().mode(),
        go_meta.file_type().is_file(),
        go_meta.uid(),
        uid,
    )
    .unwrap_or_else(|why| fail(why, 125));
    let path = runwith::gate_path(&dir, std::env::var_os("PATH").as_deref())
        .unwrap_or_else(|why| fail(why, 125));
    let err = std::process::Command::new(&program)
        .args(&args)
        .env("PATH", path)
        .exec();
    fail(
        format!("cannot run {}: {err}", program.to_string_lossy()),
        127,
    )
}

#[cfg(not(unix))]
fn run_gate(_rest: &[std::ffi::OsString]) -> ! {
    std::process::exit(125)
}

fn run_private_shim(
    store: &Store,
    dir: &std::path::Path,
    tool: &str,
    args: &[std::ffi::OsString],
) -> anyhow::Result<()> {
    #[cfg(unix)]
    let uid = rustix::process::getuid().as_raw();
    #[cfg(not(unix))]
    let uid = 0;
    let record =
        varve_core::runwith::read_shim_dir(dir, uid).map_err(|why| anyhow::anyhow!(why))?;
    if !record.overrides.iter().any(|o| o.tool == tool) {
        bail!(
            "{} is a --with shim directory for {}, not for '{tool}' — refusing",
            dir.display(),
            varve_core::runwith::env_value(&record.with)
        );
    }
    let cwd = std::env::current_dir().context("cannot determine working directory")?;
    let here = discover::find_pin(&cwd).and_then(|pin| std::fs::canonicalize(pin).ok());
    if here.as_deref() != Some(record.pin.as_path()) {
        return dispatch(
            store,
            None,
            OneCommand {
                hide: Some(dir),
                ..OneCommand::default()
            },
            tool,
            args,
            true,
        );
    }
    dispatch(
        store,
        None,
        OneCommand {
            with: &record.with,
            recorded: Some(&record),
            hide: None,
        },
        tool,
        args,
        false,
    )
}

/// `refuse` when varve.toml already overrides `tool`: an override of an
/// override (DD-043 (3)). Replacing the declared one would run a mix the
/// reviewed pin never named while every report took its override as what ran.
fn refuse_override_of_override(
    pin: &Pin,
    pin_file: &std::path::Path,
    asked: &str,
    tool: &str,
) -> anyhow::Result<()> {
    if let Some(o) = pin
        .overrides
        .iter()
        .find(|o| o.tool.eq_ignore_ascii_case(tool))
    {
        bail!(
            "--with {asked}: {} already overrides '{}' with layer {} ({}) — an override of an \
             override is refused. Run without --with {tool}, or change the override in \
             varve.toml.",
            pin_file.display(),
            o.tool,
            o.layer,
            o.digest,
        );
    }
    Ok(())
}

/// Turn each `--with tool@version` into an in-memory `[toolchain.override]`
/// on `pin` (REQ-RUNWITH-001, DD-043 (7)). Nothing is written: `pin` is the
/// caller's copy, and the store is only read. Every refusal here happens
/// before anything runs.
fn apply_with(
    ctx: &ProjectCtx,
    pin: &mut Pin,
    pin_file: &std::path::Path,
    with: &[varve_core::runwith::WithRequest],
) -> anyhow::Result<Vec<varve_core::ToolOverride>> {
    if with.is_empty() {
        return Ok(Vec::new());
    }
    // The same tool overridden in varve.toml AND by --with is refused, not
    // replaced.
    for r in with {
        refuse_override_of_override(pin, pin_file, &r.to_string(), &r.tool)?;
    }
    // Clause 4 first, from the pin as it stands: --with replaces a tool the
    // pinned composition dispatches here, it never adds one. Asked before any
    // layer is looked for, so the reason given is the real one.
    let base = resolve(pin, &ctx.store)?;
    for r in with {
        if !base.tools.iter().any(|(name, _)| *name == r.tool) {
            let mut available: Vec<&str> = base.tools.iter().map(|(n, _)| n.as_str()).collect();
            available.sort();
            return Err(
                anyhow::Error::from(varve_core::ResolveError::OverrideNotInPin {
                    tool: r.tool.clone(),
                    layer: base.layer.layer.to_string(),
                    available: if available.is_empty() {
                        "nothing".into()
                    } else {
                        available.join(", ")
                    },
                })
                .context(format!("--with {r} is an override for this one command")),
            );
        }
    }
    let host = varve_core::host_platform();
    let realm = pin
        .realm
        .clone()
        .unwrap_or_else(|| "(none: the store VARVE_TRUST_ROOT vouches for)".into());
    let mut chosen = Vec::with_capacity(with.len());
    for r in with {
        let here = varve_core::runwith::carriers(&ctx.store, &r.tool, &host)?;
        let mut elsewhere = Vec::new();
        for (_, partition) in ctx.store.partitions() {
            if partition.root() != ctx.store.root() {
                elsewhere.extend(varve_core::runwith::carriers(&partition, &r.tool, &host)?);
            }
        }
        chosen.push(varve_core::runwith::choose(
            r,
            &realm,
            pin.channel.as_str(),
            &host,
            &here,
            &elsewhere,
        )?);
    }
    pin.overrides.extend(chosen.iter().cloned());
    pin.overrides.sort_by(|a, b| a.tool.cmp(&b.tool));
    Ok(chosen)
}

/// What `varve run --with` adds to one dispatch (REQ-RUNWITH-001).
#[derive(Default, Clone, Copy)]
struct OneCommand<'a> {
    /// The `--with` requests, asked on the command line or recorded.
    with: &'a [varve_core::runwith::WithRequest],
    /// Set for a private shim of a live run: its record, checked against
    /// what `with` resolves to now.
    recorded: Option<&'a varve_core::runwith::ShimRecord>,
    /// A directory left out of the PATH a passthrough searches: the private
    /// shim directory, when its wrapper falls through like a regular shim.
    hide: Option<&'a std::path::Path>,
}

fn dispatch(
    store: &Store,
    override_layer: Option<&str>,
    one: OneCommand<'_>,
    tool: &str,
    args: &[std::ffi::OsString],
    via_shim: bool,
) -> anyhow::Result<()> {
    let OneCommand {
        with,
        recorded,
        hide,
    } = one;
    // The PATH a passthrough searches. A private --with shim falling through
    // like a regular shim leaves its own directory out, so it cannot find
    // itself and loop.
    let path_var = std::env::var_os("PATH").map(|path| match hide {
        Some(hidden) => std::env::join_paths(
            std::env::split_paths(&path).filter(|entry| entry.as_path() != hidden),
        )
        .unwrap_or(path),
        None => path,
    });
    let ctx = dispatch_ctx(store)?;
    // Kept before the move: a refusal below names the pin that caused it, and
    // the realm is what makes that sentence answer the user's real question.
    let pin_file = ctx.root.join("varve.toml");
    // Inside a LIVE `varve run --with` tree of this project (its private
    // directory on PATH, its lock held), a plain run or a regular shim never
    // applies that tree's record: ambient state (PATH, the environment) may
    // make varve REFUSE, never select a different tool. A tool the tree
    // overrides is refused — its bare name already resolves to the override
    // through PATH. Any other tool runs from the pin, and the VARVE_WITH and
    // VARVE_OVERRIDES the tree set are passed through unchanged, so its
    // subtree still reports what its bare calls get.
    let outer = if recorded.is_none() {
        same_project_tree(&pin_file)
    } else {
        None
    };
    if let (true, Some(record)) = (with.is_empty(), &outer) {
        if varve_core::runwith::overrides_tool(record, tool) {
            bail!(
                "'{tool}' is overridden by the running `varve run --with {}` this command is \
                 inside, and its bare name already resolves to the override through PATH \
                 (call `{}`). A plain `varve run` or a regular shim here would run the pinned \
                 '{tool}' while that command's environment says otherwise — refused.",
                varve_core::runwith::env_value(&record.with),
                tool.rsplit('/').next().unwrap_or(tool)
            );
        }
        if let Some(layer) = override_layer {
            bail!(
                "--varve {layer} inside a running `varve run --with {}` would run another \
                 layer while every bare call in that command keeps its override. Run it \
                 outside that command.",
                varve_core::runwith::env_value(&record.with)
            );
        }
    }
    let inherit_identity = with.is_empty() && outer.is_some();
    let pinned_realm = ctx.pin.realm.clone();
    let pinned_channel = ctx.pin.channel;
    let mut pin = ctx.pin.clone();
    if let (Some(layer), Some(first)) = (override_layer, with.first()) {
        // The same reason as the project overrides below: one layer swapped whole, plus a tool from
        // another, is a toolchain nobody declared.
        bail!(
            "--varve {layer} runs ONE layer, but --with {first} takes '{}' from another — the \
             combination is a toolchain nobody declared. Use one or the other.",
            first.tool
        );
    }
    if let Some(layer) = override_layer {
        // A one-off layer plus this project's overrides would be a mix nobody
        // declared (REQ-OVERRIDE-001): refused, naming both, rather than
        // silently dropping either.
        if !pin.overrides.is_empty() {
            bail!(
                "--varve {layer} runs ONE layer, but {} overrides {} from other layers — the \
                 combination is a toolchain nobody declared. Run without --varve, or from a \
                 directory whose varve.toml has no [toolchain.override.*].",
                pin_file.display(),
                pin.overrides
                    .iter()
                    .map(|o| format!("{} ({} {})", o.tool, o.layer, o.digest))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        // A one-off: resolve another layer for this invocation only. The
        // checked-in pin is not read past this point and never written.
        pin.layer = layer.parse()?;
        pin.digest = None;
    }
    // `varve run --with` (not a private shim) spawns its command with a
    // private shim directory first on PATH; everything else execs.
    let spawn = !with.is_empty() && recorded.is_none();
    // A --with inside a live one of the SAME project would report only its
    // own overrides while bare calls still reached the outer's (clause 3).
    // Refused; a live --with of another project is no business of this one.
    if let (true, Some(record)) = (spawn, &outer) {
        bail!(
            "--with {} is nested inside a running `varve run --with {}` of this project, whose \
             private shims are first on PATH — its environment would not say what bare calls \
             run. Put every --with on the outer command instead.",
            varve_core::runwith::env_value(with),
            varve_core::runwith::env_value(&record.with)
        );
    }
    let chosen = apply_with(&ctx, &mut pin, &pin_file, with)?;
    // A private shim's record must say exactly what its --with resolves to
    // now; an edited one would make VARVE_WITH describe something else.
    if let Some(record) = recorded {
        varve_core::runwith::record_matches(record, &chosen).map_err(|why| anyhow::anyhow!(why))?;
    }
    let resolved = match resolve(&pin, &ctx.store) {
        Ok(resolved) => resolved,
        Err(e) if with.is_empty() => return Err(e.into()),
        // Say which override the refusal is about: the message names
        // `[toolchain.override.<tool>]`, which for --with is in memory only.
        Err(e) => {
            return Err(anyhow::Error::from(e).context(format!(
                "--with {} is applied as an in-memory override: {}",
                varve_core::runwith::env_value(with),
                pin.overrides
                    .iter()
                    .filter(|o| with.iter().any(|r| r.tool == o.tool))
                    .map(|o| format!(
                        "[toolchain.override.{}] layer {} {}",
                        o.tool, o.layer, o.digest
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
    };
    vouch_for_resolved(&ctx, &resolved)?;
    refuse_unreachable_override(&resolved, tool)?;
    // Under `varve run --with` the command may be a program the layer does
    // not carry — a script, `make` — run from PATH with the private shims
    // first (REQ-RUNWITH-001). Never a name the layer HOLDS or CARRIES: a
    // carried tool is never run from outside the layer (REQ-PASSTHROUGH-001
    // clause 2), and a composition varve cannot read counts as carrying it.
    // Only an ASCII bare name or an explicit path: a non-ASCII spelling can
    // fold onto a carried name, and an unresolved `realm/tool` is a selector,
    // not a path relative to the working directory.
    // A bare name is looked up in the ABSOLUTE PATH entries only: `.` or any
    // relative entry would run a file from the repository.
    let ambient = (spawn
        && varve_core::runwith::may_run_unlisted(tool)
        && dispatch_target(&resolved, tool).is_none()
        && held_payload(&ctx.store, &resolved.layer, tool).is_none()
        && varve_core::carried_tool_names(&pin, &resolved.layer, &ctx.store)
            .is_ok_and(|names| !names.contains(&tool.to_ascii_lowercase())))
    .then(|| {
        varve_core::runwith::find_program(tool, std::env::var_os("PATH").as_deref(), |p| {
            is_program(p)
        })
    })
    .flatten();
    if spawn
        && ambient.is_none()
        && tool.contains('/')
        && varve_core::runwith::may_run_unlisted(tool)
        && !is_program(std::path::Path::new(tool))
    {
        bail!("'{tool}' is not an executable file — nothing was started");
    }
    let target = match &ambient {
        Some(program) => Some((tool, program.as_path())),
        None => dispatch_target(&resolved, tool),
    };
    let Some((tool, path)) = target else {
        // The same correction `which` carries: the layer HOLDS a `wit`, `crate`
        // or `vsix` payload, it just does not dispatch one (REQ-INSPECT-001
        // clause 3). "not part of layer" sends the reader to re-deposit
        // something that is already there.
        if let Some((kind, version, in_layer)) = held_payload(&ctx.store, &resolved.layer, tool) {
            bail!(
                "'{tool}' is a HELD `{kind}` payload{version} of layer {in_layer}, not a \
                 dispatched tool — varve cannot exec it. Only a `tool` is dispatched by name. \
                 Run `varve inspect` to see every payload, or the matching `varve export-*` \
                 to materialise this one.",
                version = match version {
                    Some(v) => format!(" ({v})"),
                    None => String::new(),
                },
            );
        }
        // Name the PIN, not just the layer. A shim directory serves every
        // realm (one `cd` switches toolchains), so the honest question when a
        // familiar tool stops working is not "what is in this layer" but "why
        // is this directory pinned to that layer" — and the answer is a file
        // the user can open. Reported from a real session: a `rivet` shim
        // refused inside a project pinned to an unrelated realm, and the
        // message named neither the realm nor the varve.toml that chose it.
        //
        // Then say what the person CAN do (REQ-SHIMFALLBACK-001): this refuses
        // and runs nothing — an ambient binary never executes through varve —
        // but a refusal that hides the tool installed next door, or the layer
        // that carries it, sends people to edit PATH, which shadows the layer.
        //
        // The one exception is the user's own opt-in (REQ-PASSTHROUGH-001):
        // only for a SHIM (`varve run` never passes through), only when the
        // layer carries no provider of the name at all, and only when a file
        // outside every repository says so. The layer is asked first, so a
        // carried tool never even reads that file.
        let mut config_note = String::new();
        //
        // "Carries" is the whole composition's manifests, not the names the pin
        // exposes, and it is asked case-insensitively; a layer whose manifests
        // cannot be read is treated as carrying the tool (fail closed).
        let passthrough_possible = via_shim && override_layer.is_none();
        let carried = if passthrough_possible && !tool.is_ascii() {
            // Folding is ASCII only; a filesystem may fold more, so a
            // non-ASCII request has no sound comparison. Refuse.
            Err(format!(
                "the requested name ({}) is not ASCII and cannot be compared safely \
                 with what the layer carries",
                tool.escape_default()
            ))
        } else if passthrough_possible {
            varve_core::carried_tool_names(&pin, &resolved.layer, &ctx.store)
                .map(|names| names.contains(&tool.to_ascii_lowercase()))
        } else {
            Ok(true)
        };
        if passthrough_possible && carried != Ok(true) {
            match user_passthrough() {
                Ok(user) if user.allow.permits(tool) => match &carried {
                    Err(why) => {
                        config_note = format!(
                            "\nNote: passthrough is refused because what the layer carries \
                             could not be determined: {why}."
                        );
                    }
                    Ok(_) => {
                        // A passthrough sets this for the process it runs. Seeing
                        // it again for the SAME tool means the "ambient" binary
                        // led back to a varve shim that `is_varve` cannot
                        // recognise (a copy or hardlink of the binary): refuse
                        // rather than exec forever.
                        if passthrough_landed_on_me(tool) {
                            bail!(
                                "passthrough loop: '{tool}' already passed through to a binary \
                                 on PATH, and that binary is another varve shim (a copy or link \
                                 of varve that is not this one) — refusing to pass through \
                                 again. Remove the extra varve shim for '{tool}' from PATH."
                            );
                        }
                        let hops_env = std::env::var_os(PASSTHROUGH_HOPS);
                        if varve_core::shimfallback::hops(hops_env.as_deref(), tool)
                            >= varve_core::shimfallback::MAX_PASSTHROUGH_HOPS
                        {
                            bail!(
                                "passthrough loop: '{tool}' has been passed through {} times in \
                                 one chain of processes — a wrapper or script on PATH leads back \
                                 to a varve shim for '{tool}'. Refusing to pass through again.",
                                varve_core::shimfallback::MAX_PASSTHROUGH_HOPS
                            );
                        }
                        let me = std::env::current_exe().ok();
                        if let Some(binary) = varve_core::shimfallback::ambient_binary(
                            path_var.as_deref(),
                            tool,
                            &store.root().join("shims"),
                            me.as_deref(),
                            &std::env::current_dir().unwrap_or_default(),
                        ) {
                            eprintln!(
                                "{}",
                                varve_core::shimfallback::notice(
                                    tool,
                                    &binary,
                                    &resolved.layer.layer.to_string(),
                                    user.source.as_deref(),
                                )
                            );
                            // No VARVE_LAYER*: the tool is not the layer's, and
                            // saying otherwise would be the lie this prevents.
                            let landed = std::fs::canonicalize(&binary).unwrap_or(binary.clone());
                            let mut cmd = std::process::Command::new(binary);
                            cmd.args(args)
                                .env(PASSTHROUGH_MARK, tool)
                                .env(PASSTHROUGH_EXE, landed)
                                .env(
                                    PASSTHROUGH_HOPS,
                                    varve_core::shimfallback::with_hop(hops_env.as_deref(), tool),
                                );
                            return launch(cmd, tool);
                        }
                    }
                },
                Ok(_) => {}
                Err(problem) => config_note = format!("\nNote: {problem}."),
            }
        }
        let args_quoted = args
            .iter()
            .map(|a| varve_core::shellquote::quote_sh(&a.to_string_lossy()))
            .collect::<Vec<_>>()
            .join(" ");
        let options = varve_core::shimfallback::describe(
            tool,
            &args_quoted,
            &pin_file,
            &varve_core::shimfallback::on_path(
                path_var.as_deref(),
                tool,
                &store.root().join("shims"),
            ),
            &varve_core::shimfallback::carriers(&ctx.store, tool, &resolved.layer.digest),
            pinned_channel,
            pinned_realm.as_deref(),
        );
        let to_realm = match pinned_realm.as_deref() {
            Some(r) => format!(" to realm '{r}'"),
            None => String::new(),
        };
        // The layer carries it — for other platforms only (REQ-PLATFORM-001):
        // name the platform rather than claim it is not part of the layer, and
        // do not blame the pin for what is a missing build.
        if let Some(gap) = varve_core::platform_gap(&pin, &resolved.layer, &ctx.store, tool) {
            bail!(
                "{gap}.\nThis directory is pinned by {}{to_realm}. `varve inspect` lists \
                 every payload in the pinned layer.\n{options}{config_note}",
                pin_file.display(),
            );
        }
        bail!(
            "tool '{tool}' is not part of layer {} — it exposes: {}.\n\
             This directory is pinned by {}{to_realm}, which is why '{tool}' does not \
             resolve here even though a shim for it exists (one shim directory \
             serves every realm). `varve inspect` lists every payload in the \
             pinned layer; `varve docs pins` explains switching.\n{options}{config_note}",
            resolved.layer.layer,
            addressable(&resolved),
            pin_file.display(),
        );
    };
    // A layer installed for another platform dispatches nothing: its record
    // is what `verify` checked it against, so running it here would run a
    // binary verify vouched for on another machine (review of varve#419).
    if ambient.is_none() {
        let runner = resolved.runners.get(tool).and_then(|c| c.path.as_deref());
        for p in std::iter::once(path).chain(runner) {
            if let Some((layer, platform)) =
                varve_core::installed_for_another_platform(&pin, &resolved.layer, &ctx.store, p)
            {
                bail!(
                    "tool '{tool}' would run from layer {} ({}), which was installed for \
                     {platform}, not this machine ({}) — its payloads were selected for that \
                     platform, so nothing was started. `varve install` this project on this \
                     machine to run it here.",
                    layer.layer,
                    layer.digest,
                    varve_core::host_platform()
                );
            }
        }
    }
    // Runnered entries (portable wasm) execute through their runner — from
    // the SAME verified layer, never from PATH (REQ-RUNNER-001).
    let mut cmd = if let Some(contract) = resolved.runners.get(tool) {
        // The runner of the SAME layer set as the tool (REQ-RUNNER-001):
        // `resolve` paired each contract with its layer's runner binary.
        let Some(runner_path) = contract.path.as_ref() else {
            bail!(
                "tool '{tool}' runs via '{runner}' but the layer does not expose it — refusing",
                runner = contract.tool
            );
        };
        let mut cmd = std::process::Command::new(runner_path);
        cmd.args(&contract.args).arg(path);
        for arg in args {
            if let Some(prefix) = &contract.arg_prefix {
                cmd.arg(prefix);
            }
            cmd.arg(arg);
        }
        cmd
    } else {
        let mut cmd = std::process::Command::new(path);
        cmd.args(args);
        cmd
    };
    cmd.env("VARVE_LAYER", resolved.layer.layer.to_string())
        .env("VARVE_LAYER_MANIFEST_DIGEST", &resolved.layer.digest);
    // REQ-OVERRIDE-001 clause 3, DD-043 (5): VARVE_LAYER stays the pinned
    // layer, and a MIXED toolchain says so beside it. A pure one REMOVES any
    // inherited value: a tool run by a mixed project's script must not hand
    // the mix on to a pure project's tool as though it were its own.
    // Inside a live --with tree of this project both are passed through
    // UNCHANGED (inherited, not re-derived, not stripped): they describe what
    // bare calls in that tree get, which is what this tool's subtree gets.
    if inherit_identity {
        // left as inherited
    } else if resolved.is_mixed() {
        cmd.env(
            "VARVE_OVERRIDES",
            varve_core::overrides::env_value(&resolved.recorded_overrides()),
        );
    } else {
        cmd.env_remove("VARVE_OVERRIDES");
    }
    // REQ-RUNWITH-001 clause 3: what was ASKED for (tool@version) beside what
    // it resolved to (VARVE_OVERRIDES). Removed when nothing was asked, so an
    // inherited value never describes a run that had no --with.
    if inherit_identity {
        // left as inherited
    } else if with.is_empty() {
        cmd.env_remove("VARVE_WITH");
    } else {
        cmd.env("VARVE_WITH", varve_core::runwith::env_value(with));
    }
    if spawn {
        return spawn_with_private_shims(cmd, &ctx, &pin_file, &resolved, with, tool);
    }
    launch(cmd, tool)
}

/// Run the command as a child of this process (REQ-RUNWITH-001) with a
/// private shim directory first on its PATH, wait for it, remove the
/// directory, and end as it ended (`runwith::ending`).
///
/// Order matters. The directory is made first (so its name is ours before it
/// appears in any process's arguments); then the command is started through a
/// gate — this binary, `runwith::GATE_MARKER` — BEFORE any signal handler is
/// installed, so it holds this process's inherited signal dispositions. Then
/// SIGCHLD and the handlers go in, and only then is the directory filled
/// (varve's own copy, the wrappers), checked and released. Until the handlers
/// are in, only the empty directory exists. The gate is
/// also the oracle for signals during setup: one it did not ignore kills it,
/// and the run ends as the gate did; one it ignored changes nothing.
fn spawn_with_private_shims(
    cmd: std::process::Command,
    ctx: &ProjectCtx,
    pin_file: &std::path::Path,
    resolved: &varve_core::Resolved,
    with: &[varve_core::runwith::WithRequest],
    tool: &str,
) -> anyhow::Result<()> {
    let record = varve_core::runwith::ShimRecord {
        pin: std::fs::canonicalize(pin_file)
            .with_context(|| format!("cannot locate {}", pin_file.display()))?,
        overrides: resolved
            .recorded_overrides()
            .into_iter()
            .filter(|o| with.iter().any(|r| r.tool == o.tool))
            .collect(),
        with: with.to_vec(),
    };
    // Everything that can refuse without side effects, first.
    let parent = private_shim_parent(ctx)?;
    let varve = std::env::current_exe().context("cannot locate the varve binary")?;
    run_gated(cmd, &parent, &record, &varve, tool)
}

/// A program a bare command name may resolve to: an executable regular file.
fn is_program(path: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

/// The record of a LIVE `varve run --with` tree of THIS project whose private
/// directory is on PATH, if any. Unreadable or foreign entries are skipped:
/// what is found here can only make varve refuse.
fn same_project_tree(pin_file: &std::path::Path) -> Option<varve_core::runwith::ShimRecord> {
    #[cfg(unix)]
    {
        let here = std::fs::canonicalize(pin_file).ok()?;
        let uid = rustix::process::getuid().as_raw();
        varve_core::runwith::outer_shim_dirs(std::env::var_os("PATH").as_deref())
            .into_iter()
            .filter_map(|dir| varve_core::runwith::read_shim_dir(&dir, uid).ok())
            .find(|record| record.pin == here)
    }
    #[cfg(not(unix))]
    {
        let _ = pin_file;
        None
    }
}

/// One line on stderr when a live `varve run --with` tree is on PATH: what
/// `which`, `status` and `verify` report is the pin, not what a bare call in
/// that tree reaches.
fn note_live_tree() {
    #[cfg(unix)]
    {
        let uid = rustix::process::getuid().as_raw();
        if let Some(record) =
            varve_core::runwith::outer_shim_dirs(std::env::var_os("PATH").as_deref())
                .into_iter()
                .find_map(|dir| varve_core::runwith::read_shim_dir(&dir, uid).ok())
        {
            eprintln!(
                "varve: note: inside a running `varve run --with {}` — a bare call there reaches \
                 its override through PATH; this reports the pin",
                varve_core::runwith::env_value(&record.with)
            );
        }
    }
}

/// Where the private shim directory is made: TMPDIR, canonical, checked. It is
/// never under the varve root or the project (refused there, not moved), it
/// holds no ':' or newline (either would split PATH), and neither TMPDIR nor
/// any directory above it may let anyone else replace what is in it
/// (`runwith::check_temp_tree`).
fn private_shim_parent(ctx: &ProjectCtx) -> anyhow::Result<PathBuf> {
    let tmp = std::env::temp_dir();
    let parent = std::fs::canonicalize(&tmp)
        .with_context(|| format!("TMPDIR {} cannot be resolved", tmp.display()))?;
    varve_core::runwith::check_path_chars(&parent).map_err(|why| anyhow::anyhow!(why))?;
    let canonical =
        |p: &std::path::Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let (root, project) = (canonical(&ctx.base_root), canonical(&ctx.root));
    varve_core::runwith::check_not_inside(&parent, &[&root, &project])
        .map_err(|why| anyhow::anyhow!(why))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        varve_core::runwith::check_temp_tree(&parent, rustix::process::getuid().as_raw(), |dir| {
            std::fs::symlink_metadata(dir)
                .map(|m| (m.uid(), m.permissions().mode()))
                .map_err(|e| format!("{} (above TMPDIR) cannot be read: {e}", dir.display()))
        })
        .map_err(|why| anyhow::anyhow!(why))?;
    }
    Ok(parent)
}

/// A fresh, unpredictable name for the private directory.
fn private_dir_name() -> String {
    use std::hash::{BuildHasher, Hasher};
    let word = |salt: u64| {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(salt);
        h.write_u32(std::process::id());
        if let Ok(t) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            h.write_u128(t.as_nanos());
        }
        h.finish()
    };
    varve_core::runwith::shim_dir_name(word(1), word(2))
}

#[cfg(unix)]
fn run_gated(
    cmd: std::process::Command,
    parent: &std::path::Path,
    record: &varve_core::runwith::ShimRecord,
    varve: &std::path::Path,
    tool: &str,
) -> anyhow::Result<()> {
    use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process, waitid};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::process::ExitStatusExt;
    use varve_core::runwith::{self, Ending};

    // 1. The directory first: made 0700, exclusively (an existing one is never
    //    used), BEFORE its name appears in any process's arguments, so nobody
    //    can make it in our place. Its wrappers will name `<dir>/.v/varve` in
    //    their first line, so that path must be nameable before anything is
    //    made. No handler is installed yet; creating a directory installs none.
    //    Until the handlers are in (step 3) only this EMPTY directory exists,
    //    so that is all a signal in that window can leave behind.
    let dir = parent.join(private_dir_name());
    runwith::check_path_chars(&dir).map_err(|why| anyhow::anyhow!(why))?;
    let interpreter = dir.join(runwith::INTERPRETER);
    runwith::wrapper_text(&interpreter).map_err(|why| anyhow::anyhow!(why))?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .with_context(|| format!("cannot create the private shim directory {}", dir.display()))?;
    let shown = dir.display().to_string();
    let finish = |lock: Option<std::fs::File>| {
        drop(lock);
        if let Err(e) = std::fs::remove_dir_all(&dir) {
            eprintln!(
                "varve: warning: could not remove the --with shim directory {shown}: {e} — its \
                 shims refuse now that this run has ended; remove it by hand"
            );
        }
    };
    let made = (|| -> anyhow::Result<(u64, u64)> {
        let meta =
            std::fs::symlink_metadata(&dir).context("cannot read the private shim directory")?;
        runwith::check_created_dir(
            &dir,
            meta.file_type().is_dir(),
            meta.uid(),
            meta.permissions().mode(),
            rustix::process::getuid().as_raw(),
        )
        .map_err(|why| anyhow::anyhow!(why))?;
        Ok((meta.dev(), meta.ino()))
    })();
    let made = match made {
        Ok(made) => made,
        Err(e) => {
            finish(None);
            return Err(e);
        }
    };

    // 2. The gate — this binary, run again — BEFORE any handler: it inherits
    //    our dispositions. It is told the directory and our pid, and waits.
    //    It execs once, almost at once after release; the private copy of
    //    varve (step 4) is for the long-lived wrappers.
    let args: Vec<std::ffi::OsString> = cmd.get_args().map(|a| a.to_os_string()).collect();
    // From the canonical path: the gate marker is honoured only from varve's
    // own file, never from a symlink to it (a regular shim).
    let gate_binary = match std::fs::canonicalize(varve) {
        Ok(path) => path,
        Err(e) => {
            finish(None);
            return Err(anyhow::Error::from(e).context("cannot locate the varve binary"));
        }
    };
    let mut gate = std::process::Command::new(&gate_binary);
    gate.args(runwith::gate_args(
        std::process::id(),
        &runwith::build_identity(),
        &dir,
        cmd.get_program(),
        &args,
    ));
    if let Some(cwd) = cmd.get_current_dir() {
        gate.current_dir(cwd);
    }
    for (key, value) in cmd.get_envs() {
        match value {
            Some(value) => gate.env(key, value),
            None => gate.env_remove(key),
        };
    }
    let mut child = match gate.spawn() {
        Ok(child) => child,
        Err(e) => {
            finish(None);
            return Err(anyhow::Error::from(e).context(format!("failed to run {tool}")));
        }
    };
    let stop_gate = |child: &mut std::process::Child| {
        let _ = child.kill();
        let _ = child.wait();
    };

    // 3. SIGCHLD caught from here, so an inherited ignore cannot make the
    //    kernel reap our children unasked; the gate keeps the inherited view.
    //    Then the handlers: a caught signal never kills this process before
    //    it has removed what it made.
    let chld = signal_hook::flag::register(
        signal_hook::consts::SIGCHLD,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );
    let signals = signal_hook::iterator::Signals::new(runwith::CAUGHT);
    let (_chld, mut signals) = match (chld, signals) {
        (Ok(chld), Ok(signals)) => (chld, signals),
        (Err(e), _) | (_, Err(e)) => {
            stop_gate(&mut child);
            finish(None);
            return Err(anyhow::Error::from(e).context("cannot install signal handling"));
        }
    };

    // 4. Fill it, now that a signal cannot interrupt us: the control
    //    directory, varve itself as `<dir>/.v/varve` (the wrappers'
    //    interpreter, living exactly as long as the directory whatever happens
    //    meanwhile to the installed binary), the lock, the record, the
    //    wrappers. Then prove a wrapper runs (a TMPDIR mounted noexec cannot),
    //    and check it is still the directory made in step 1.
    let setup = (|| -> anyhow::Result<std::fs::File> {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir.join(runwith::CONTROL))
            .context("cannot create the private shim directory's control directory")?;
        place_interpreter(varve, &interpreter)?;
        let lock = runwith::fill_shim_dir(&dir, record, &interpreter)
            .map_err(|why| anyhow::anyhow!(why))?;
        probe(&dir.join(runwith::PROBE), &[], parent)?;
        let now =
            std::fs::symlink_metadata(&dir).context("cannot read the private shim directory")?;
        runwith::check_same_dir(&dir, made, (now.dev(), now.ino()))
            .map_err(|why| anyhow::anyhow!(why))?;
        Ok(lock)
    })();
    let lock = match setup {
        Ok(lock) => lock,
        Err(e) => {
            stop_gate(&mut child);
            finish(None);
            return Err(e);
        }
    };

    // Test hook (debug builds only): hold setup here until a file is gone, so
    // a system test can signal varve with the handlers installed and the
    // directory made, but the command not yet started.
    #[cfg(debug_assertions)]
    if let Some(hold) = std::env::var_os("VARVE_TEST_PAUSE_SETUP") {
        let mut paused = hold.clone();
        paused.push(".paused");
        let _ = std::fs::write(&paused, "");
        while std::path::Path::new(&hold).exists() {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    // 4. Signals that came during setup: what `forwards` passes on goes to
    //    the gate. The gate holds the inherited dispositions, so it is the
    //    oracle: a signal it did not ignore has ended it, and the run ends as
    //    the gate did; one it ignored changed nothing.
    let gate_pid = i32::try_from(child.id()).ok().and_then(Pid::from_raw);
    for sig in signals.pending() {
        if runwith::forwards(sig)
            && let (Some(pid), Some(sig)) = (gate_pid, Signal::from_named_raw(sig))
        {
            let _ = kill_process(pid, sig);
        }
    }
    let end = |status: std::process::ExitStatus| -> ! {
        match runwith::ending(status.code(), status.signal()) {
            Ending::Exit(code) => std::process::exit(code),
            Ending::Die(sig) => die_of(sig),
        }
    };
    // A forwarded SIGTERM has been sent; give it the moment it takes.
    if let Some(pid) = gate_pid {
        let exited = waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
        );
        if matches!(exited, Ok(Some(_))) {
            let status = child.wait();
            finish(Some(lock));
            return match status {
                Ok(status) => end(status),
                Err(e) => Err(anyhow::Error::from(e).context(format!("failed to wait for {tool}"))),
            };
        }
    }

    // 5. Release the gate.
    let released = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join(runwith::GO_FILE));
    if let Err(e) = released {
        stop_gate(&mut child);
        finish(Some(lock));
        return Err(anyhow::Error::from(e).context(format!("failed to start {tool}")));
    }

    // 6. Forward what `runwith::forwards` says (SIGTERM), never after the
    //    child has exited: it is left unreaped (WNOWAIT) until forwarding
    //    stops, so its pid cannot be reused by another process.
    let handle = signals.handle();
    let forward = std::thread::spawn(move || {
        for sig in signals.forever() {
            if runwith::forwards(sig)
                && let (Some(pid), Some(sig)) = (gate_pid, Signal::from_named_raw(sig))
            {
                let _ = kill_process(pid, sig);
            }
        }
    });
    if let Some(pid) = gate_pid {
        while let Err(rustix::io::Errno::INTR) = waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        ) {}
    }
    handle.close();
    let _ = forward.join();
    let status = child.wait();
    finish(Some(lock));
    let status = status.with_context(|| format!("failed to wait for {tool}"))?;
    end(status)
}

/// Put varve itself at `to` (inside the private directory): a hard link to
/// its canonical binary, or — across filesystems, or where links to another
/// user's file are refused — a copy, closed before anything runs it (a file
/// open for writing cannot be executed: ETXTBSY).
///
/// A hard link IS the installed binary (one inode): its mode is never
/// touched — changing it would change the installed varve's, and other users
/// could no longer run it. That it runs for us is proven by the wrapper
/// probe. Only a copy, a file of our own, is created 0700.
#[cfg(unix)]
fn place_interpreter(varve: &std::path::Path, to: &std::path::Path) -> anyhow::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let source = std::fs::canonicalize(varve)
        .with_context(|| format!("cannot locate the varve binary {}", varve.display()))?;
    // A link never replaces an existing name.
    if std::fs::hard_link(&source, to).is_ok() {
        return Ok(());
    }
    // A copy is created exclusively (O_EXCL, mode 0700 from the start) and
    // closed before anything runs it.
    let mut from = std::fs::File::open(&source)
        .with_context(|| format!("cannot read the varve binary {}", source.display()))?;
    let mut copy = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(to)
        .with_context(|| format!("cannot place varve in {}", to.display()))?;
    std::io::copy(&mut from, &mut copy)
        .with_context(|| format!("cannot place varve in {}", to.display()))?;
    drop(copy);
    Ok(())
}

/// Run `program` (a probe that exits 0 at once) and require success: a
/// TMPDIR mounted noexec makes it fail to start. A probe killed by a signal
/// (a Ctrl-C during setup reaches it too) proves nothing either way and is
/// tried again; whether the run itself was interrupted is the gate's to say.
#[cfg(unix)]
fn probe(
    program: &std::path::Path,
    args: &[std::ffi::OsString],
    parent: &std::path::Path,
) -> anyhow::Result<()> {
    use std::os::unix::process::ExitStatusExt;
    let mut status = Err(std::io::Error::other("not run"));
    for _ in 0..3 {
        status = std::process::Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if !status.as_ref().is_ok_and(|s| s.signal().is_some()) {
            break;
        }
    }
    if status.as_ref().is_ok_and(|s| s.success()) {
        return Ok(());
    }
    Err(noexec(parent))
}

/// Why `--with` refuses a TMPDIR where programs cannot be run.
fn noexec(parent: &std::path::Path) -> anyhow::Error {
    anyhow::anyhow!(
        "programs in {} cannot be run (is TMPDIR on a filesystem mounted noexec?) — a --with \
         shim there would be skipped and another program run in its place. Point TMPDIR at a \
         directory programs can run from.",
        parent.display()
    )
}

/// Die of `sig` with its default action — reset, unblocked, raised — so the
/// caller sees WIFSIGNALED(sig), as it would had it run the command itself.
/// Only `runwith::REDELIVERED` signals reach here; should one not terminate,
/// exit 128 + N.
#[cfg(unix)]
fn die_of(sig: i32) -> ! {
    let _ = signal_hook::low_level::emulate_default_handler(sig);
    std::process::exit(128 + sig)
}

#[cfg(not(unix))]
fn run_gated(
    cmd: std::process::Command,
    parent: &std::path::Path,
    record: &varve_core::runwith::ShimRecord,
    varve: &std::path::Path,
    tool: &str,
) -> anyhow::Result<()> {
    let _ = (cmd, parent, record, varve);
    bail!(
        "--with needs a unix system: its private shims are scripts the kernel runs, and \
         without them `{tool}` would run without the override while its environment said \
         otherwise"
    )
}

/// Resolve which installed layer an export targets, and verify it (trust
/// first: never export from an unverifiable layer). `layer` names one
/// explicitly; `None` defaults to the resolved project pin, so an export with
/// no `--layer` tracks the pin (REQ-EXPORT-SYNC-001). Returns the store the
/// layer lives in (realm-aware on the pin path) and the verified entry.
/// The verified root of an export: which store the layer lives in, the layer,
/// and the trust root that vouched for it. The verifier travels with the target
/// because an export must follow the layer's COMPOSITION
/// (REQ-COMPOSEEXPORT-001), and each included layer is checked against its own
/// realm's root, falling back to this one where an include names no realm.
struct ExportTarget {
    store: Store,
    entry: varve_core::store::InstalledLayer,
    verifier: varve_core::PinnedKeyVerifier,
    /// The realm whose root vouched for the root layer, named for messages.
    realm: String,
    /// The overrides of the project's MIXED toolchain (REQ-OVERRIDE-001),
    /// each source layer verified. Empty for an explicit `--layer`, which
    /// names one layer and nothing else.
    overrides: Vec<varve_core::overrides::RecordedOverride>,
    /// Each override's tool and its VERIFIED source layer, for an export or
    /// a report that must name the bytes the tool actually dispatches.
    override_layers: Vec<(String, varve_core::store::InstalledLayer)>,
}

fn export_target(base: &Store, layer: Option<&str>) -> anyhow::Result<ExportTarget> {
    match layer {
        Some(l) => {
            // Search the PROJECT'S store, not the top-level core. Realms
            // partition the core, so an explicit --layer used to miss a layer
            // the same project's `which` resolves — reported as both "no trust
            // root configured" (when one was) and "layer X is not installed"
            // (when it was). This is the README's headline example
            // (REQ-STORE-001).
            let (store, verifier, realm) = match project_ctx(base) {
                Ok(ctx) => {
                    let v = ctx_verifier(&ctx)?;
                    let realm = ctx_realm_name(&ctx);
                    (ctx.store, v, realm)
                }
                // Outside a project there is no realm: the top-level core and
                // the environment's trust root are the only answer available.
                Err(_) => (
                    base.clone(),
                    trust_root()?,
                    "the environment's trust root".to_string(),
                ),
            };
            let wanted: varve_core::LayerId = l.parse()?;
            let entry = store
                .list()?
                .into_iter()
                .find(|e| e.layer == wanted)
                .with_context(|| format!("layer {l} is not installed — varve install it first"))?;
            // The platform the layer was INSTALLED for, not the host running verify
            // (varve#189). Layers installed before this was recorded have none,
            // and fall back to the host exactly as every layer used to.
            varve_core::verify_installed(&store, &entry, &verifier, &entry.verify_platform())?;
            Ok(ExportTarget {
                store,
                entry,
                verifier,
                realm,
                overrides: Vec::new(),
                override_layers: Vec::new(),
            })
        }
        None => {
            let ctx = project_ctx(base)?;
            let verifier = ctx_verifier(&ctx)?;
            let resolved = varve_core::resolve(&ctx.pin, &ctx.store)?;
            varve_core::verify_installed(
                &ctx.store,
                &resolved.layer,
                &verifier,
                &resolved.layer.verify_platform(),
            )?;
            // Every override's source layer is verified too: an export or an
            // attestation that records a MIXED toolchain vouches for all of it.
            for o in &resolved.overrides {
                varve_core::verify_installed(
                    &ctx.store,
                    &o.layer,
                    &verifier,
                    &o.layer.verify_platform(),
                )
                .with_context(|| {
                    format!(
                        "override {}: layer {} {} does not verify",
                        o.tool, o.layer.layer, o.layer.digest
                    )
                })?;
            }
            Ok(ExportTarget {
                realm: ctx_realm_name(&ctx),
                store: ctx.store,
                overrides: resolved.recorded_overrides(),
                override_layers: resolved
                    .overrides
                    .iter()
                    .map(|o| (o.tool.clone(), o.layer.clone()))
                    .collect(),
                entry: resolved.layer,
                verifier,
            })
        }
    }
}

/// How to name the realm that vouches for a project's own layers, in a message
/// a reader can act on.
fn ctx_realm_name(ctx: &ProjectCtx) -> String {
    match &ctx.realm {
        Some(r) => r.name.clone(),
        None => "this project's own trust root".to_string(),
    }
}

/// Every installed layer of the pinned composition, the pinned one first.
///
/// The walk itself lives in varve-core (`compose::walk_installed`). It used to
/// live here, where `varve-serve` could not reach it — so the viewer read the
/// pinned layer's manifest alone and told a user with a four-layer composition
/// that their layer "carries no documentation" while `export-docs` found it.
/// One walk, in the crate both binaries depend on.
fn composition_for_export(
    target: &ExportTarget,
) -> anyhow::Result<Vec<varve_core::compose::ComposedLayer>> {
    let cwd = std::env::current_dir().context("cannot determine working directory")?;
    varve_core::compose::walk_installed(
        &target.store,
        &target.entry,
        &target.verifier,
        &target.realm,
        &realm_trusts(&cwd)?,
        &target.entry.verify_platform(),
    )
    .map_err(|e| anyhow::anyhow!(e.to_string()))
}

/// Every realm this project can name, mapped to its trust — what the
/// composition walk verifies each included layer against. varve-core does not
/// read varve-realms.toml, deliberately: the crate that verifies should have no
/// opinion about where trust material lives.
/// The realms this checkout's varve-realms.toml defines, each with its source
/// and verifier, for walking a composition across realms.
struct DefinedRealms {
    /// Per realm: its sources, verifier and root, or why THIS realm cannot be
    /// used. A bad mirror spec, an unreadable root, an unresolvable entry
    /// breaks the realm it belongs to and says so when that realm is walked;
    /// it does not stop `support-horizon` for every other realm.
    realms: std::collections::BTreeMap<String, Result<DefinedRealm, String>>,
}

/// One usable realm: its sources, what verifies its manifests, its root.
type DefinedRealm = (
    varve_core::mirror::Mirrors,
    varve_core::PinnedKeyVerifier,
    varve_core::keyroles::RealmTrust,
);

impl DefinedRealms {
    /// `pinned_origin` is the origin of the PINNED realm's primary: the only
    /// registry `$VARVE_REGISTRY_AUTH` may reach through these realms
    /// (varve#312). `None` means it is unknown, and no realm gets it.
    fn open(cwd: &std::path::Path, pinned_origin: Option<&str>) -> anyhow::Result<Self> {
        let mut realms = std::collections::BTreeMap::new();
        if let Ok(names) = varve_core::realm::realm_names(cwd) {
            for name in names {
                let built = (|| -> anyhow::Result<_> {
                    let realm = varve_core::resolve_realm(cwd, &name)?;
                    // Primary then mirrors (REQ-MIRROR-002): a down primary must
                    // not fail a realm that declares working mirrors.
                    let source = varve_core::mirror::Mirrors::for_realm_under(
                        &realm.name,
                        &realm.sources,
                        &varve_core::host_platform(),
                        pinned_origin,
                    )?;
                    let trust = realm_trust(&realm)?;
                    let verifier = varve_core::PinnedKeyVerifier::from_trust(trust.clone());
                    Ok((source, verifier, trust))
                })();
                realms.insert(
                    name.clone(),
                    built.map_err(|e| format!("realm '{name}' cannot be used: {e:#}")),
                );
            }
        }
        Ok(DefinedRealms { realms })
    }
}

impl varve_core::support::RealmAccess for DefinedRealms {
    fn open(&self, realm: &str) -> Result<varve_core::support::RealmView<'_>, String> {
        let entry = self.realms.get(realm).ok_or_else(|| {
            format!(
                "names realm '{realm}', which is not defined in this checkout's \
                 varve-realms.toml, so no root here can vouch for its support window"
            )
        })?;
        let (sources, verifier, trust) = entry.as_ref().map_err(Clone::clone)?;
        Ok(varve_core::support::RealmView {
            source: varve_core::support::RealmSource::Failover(sources),
            verifier,
            trust,
        })
    }
}

/// Say, when a MIRROR (not the primary) answered an install, what bounded its
/// answer and what could not be checked against it. A mirror is accepted only
/// because this machine has history for the line: its state may lag the
/// primary's, but it is not older than what was already recorded.
/// `recorded` names that history ("high-water mark #3", "its cached
/// line-status").
fn note_mirror_acceptance(
    sources: &varve_core::mirror::Mirrors,
    line: &varve_core::Line,
    recorded: &str,
    omission_check_skipped: Option<varve_core::OmissionSkipped>,
) {
    let (Some(served), Some(primary)) = (sources.served_by(), sources.labels().first().copied())
    else {
        return;
    };
    if served == primary {
        return;
    }
    eprintln!(
        "note: a mirror's state may lag the primary's; {served} was accepted because it is not \
         older than what this machine has already recorded for line {line} ({recorded})."
    );
    if let Some(why) = omission_check_skipped {
        let because = match why {
            varve_core::OmissionSkipped::NoIndex => "it carries no line index",
            varve_core::OmissionSkipped::CannotEnumerate => {
                "it carries an index but cannot list the layers it serves, so there is nothing \
                 to compare the index with"
            }
        };
        eprintln!(
            "note: the omission check could not run against the mirror {served}: {because}, so a \
             layer the realm's signed index names could be hidden from this answer."
        );
    }
}

/// What bounded a mirror's answer when there is no high-water mark: the cached
/// line-status, or, when a status verified in this run has a higher counter
/// (varve#311), that one: a status an earlier source verified, or the answering
/// source's own, so the wording claims neither. Said as it is so the notice does not credit the cache
/// for a bound the cache did not supply.
fn status_bound(
    carried: Option<varve_core::LineStatus>,
    cached: Option<varve_core::LineStatus>,
) -> String {
    match carried {
        Some(c) if cached.as_ref().is_none_or(|k| c.counter > k.counter) => format!(
            "a line-status verified in this run (counter {}), newer than any cached",
            c.counter
        ),
        _ => "its cached line-status".to_string(),
    }
}

/// The error for a realm whose sources did not produce an answer.
///
/// A TERMINAL failure (a verified verdict such as a rollback refusal, or a
/// local error) is returned on its own, unchanged: it is the answer, and the
/// sources that came before it merely did not answer. Otherwise a single
/// source keeps its own error, and several are listed in the order tried so
/// an operator sees that the mirror was asked and what it said.
fn sources_failed(
    realm: &str,
    mut failures: Vec<(String, varve_core::InstallError)>,
) -> anyhow::Error {
    let terminal = failures.last().is_some_and(|(_, e)| !e.fails_over());
    if terminal || failures.len() == 1 {
        let several = failures.len() > 1;
        let (label, e) = failures.pop().expect("a failed attempt has a failure");
        let e = anyhow::Error::new(e);
        // A verdict reached on a LATER source says which one produced it, so
        // it is not mistaken for the primary's.
        return if several {
            e.context(format!(
                "(the verdict of {label}, after earlier sources failed)"
            ))
        } else {
            e
        };
    }
    let listing = failures
        .iter()
        .map(|(label, e)| format!("\n  {label}: {e}"))
        .collect::<String>();
    anyhow::anyhow!(
        "no source of realm '{realm}' supplied a layer that verifies against the realm's trust \
         root. Tried {} source(s) in order:{listing}",
        failures.len()
    )
}

fn realm_trusts(
    cwd: &std::path::Path,
) -> anyhow::Result<std::collections::BTreeMap<String, varve_core::keyroles::RealmTrust>> {
    let mut out = std::collections::BTreeMap::new();
    let Ok(names) = varve_core::realm::realm_names(cwd) else {
        return Ok(out);
    };
    for name in names {
        // A realm whose trust cannot be built (a roles realm with no usable
        // delegation) is left out, and the walk then names it as undefined:
        // closed, never a quiet fall back to its root.
        if let Ok(realm) = varve_core::resolve_realm(cwd, &name)
            && let Ok(trust) = realm.trust()
        {
            out.insert(name, trust);
        }
    }
    Ok(out)
}

/// Bind an export directory to the layer that produced it: write a
/// `.varve-export.json` stamp (REQ-EXPORT-SYNC-001) so `varve verify --export`
/// can later catch a stale export whose pin has moved on.
fn write_export_stamp(
    out: &std::path::Path,
    target: &ExportTarget,
    kind: &str,
) -> anyhow::Result<()> {
    let entry = &target.entry;
    // Scanned AFTER the adapter finished writing: the stamp records the tree
    // as it now is, which is what `verify --export` re-hashes (varve#288).
    // The session's ambient-tool policy is part of the provenance: an export
    // made where shims could run PATH binaries says so (REQ-PASSTHROUGH-001).
    let stamp =
        varve_core::exportstamp::stamp_for(out, &entry.layer.to_string(), &entry.digest, kind)?
            .with_ambient_tools(ambient_policy())
            // DD-043 (6): a MIXED toolchain's export says so in its identity.
            .with_overrides(target.overrides.clone());
    varve_core::exportstamp::write_stamp(out, &stamp)?;
    println!(
        "stamped {} — export bound to layer {} ({}){}; `varve verify --export {}` checks it",
        out.join(varve_core::exportstamp::STAMP_FILE).display(),
        stamp.layer,
        entry.digest,
        if target.overrides.is_empty() {
            String::new()
        } else {
            format!(
                ", MIXED with {}",
                varve_core::overrides::env_value(&target.overrides)
            )
        },
        out.display(),
    );
    Ok(())
}

fn export_bazel(store: &Store, layer: Option<&str>, out: &std::path::Path) -> anyhow::Result<()> {
    let target = export_target(store, layer)?;
    let layers = composition_for_export(&target)?;
    report_composition(&layers);
    // One registry per TOOL, unioned across the composition. A tool name is
    // dispatchable, so the tool rule applies here rather than the payload rule
    // (REQ-COMPOSEEXPORT-001 clause 2): two layers claiming one name is
    // ambiguous unless they agree byte for byte.
    let mut registries: std::collections::BTreeMap<String, (serde_json::Value, String)> =
        std::collections::BTreeMap::new();
    for l in &layers {
        let payload = std::fs::read(l.entry.root.join("layer.json"))?;
        let manifest = varve_core::LayerManifest::parse(&payload)?;
        let export = varve_core::bazel::export(&manifest);
        for (tool, json) in export.registries {
            // An overridden tool's registry comes from its override layer
            // below; what the composition says about it is not exported, so
            // two of its layers disagreeing about it refuses nothing.
            if target.override_layers.iter().any(|(t, _)| *t == tool) {
                continue;
            }
            if let Some((first, first_realm)) = registries.get(&tool)
                && first != &json
            {
                bail!(
                    "tool '{tool}' is described differently by two layers in this composition \
                     (realm '{first_realm}' and realm '{}') — refusing to choose which \
                     checksum registry is the real one",
                    l.realm
                );
            }
            registries.insert(tool, (json, l.realm.clone()));
        }
        for (tool, platform, reason) in &export.skipped {
            eprintln!("skipped {tool} ({platform}): {reason}");
        }
    }
    // A MIXED toolchain (REQ-OVERRIDE-001): the overridden tool's registry is
    // the OVERRIDE layer's, never the composition's, so Bazel fetches the
    // tool `varve run` dispatches. One the override layer cannot describe is
    // refused rather than written from the pin's.
    for (tool, layer) in &target.override_layers {
        let payload = std::fs::read(layer.root.join("layer.json"))?;
        let manifest = varve_core::LayerManifest::parse(&payload)?;
        match varve_core::bazel::export(&manifest).registries.remove(tool) {
            Some(json) => {
                registries.insert(tool.clone(), (json, target.realm.clone()));
            }
            // As for any tool without provenance: no registry file — and never
            // the pinned layer's, which describes a tool this project does
            // not run.
            None => eprintln!(
                "skipped {tool}: overridden by layer {} ({}), which records no source \
                 provenance for it — no registry is written for it (the pinned layer's would \
                 describe a tool this project does not run)",
                layer.layer, layer.digest
            ),
        }
    }
    // Everything that can refuse is decided BEFORE the directory changes, so
    // a refusal leaves it as it was: first whether there is anything to
    // export at all, then every stale registry to remove.
    if registries.is_empty() {
        bail!(
            "nothing exported — no entry in layer {} (or the {} layer(s) it composes) carries \
             source provenance",
            target.entry.layer,
            layers.len() - 1
        );
    }
    // A re-export removes every registry the last export here wrote and this
    // one does not — an override added, removed or swapped, a pin moved —
    // so the new stamp never seals a registry for a tool this project does
    // not run (REQ-OVERRIDE-001, REQ-EXPORT-SYNC-001). A `*.json` no export
    // recorded, or one edited since, is refused rather than deleted.
    let written: std::collections::BTreeSet<String> = registries
        .keys()
        .map(|tool| format!("{tool}.json"))
        .collect();
    let present = if out.is_dir() {
        varve_core::exportstamp::scan_tree(out)?
    } else {
        Vec::new()
    };
    let prior = varve_core::exportstamp::read_stamp(out).ok();
    let stale = varve_core::exportstamp::stale_registries(prior.as_ref(), &present, &written)
        .map_err(|e| anyhow::anyhow!("{}: {e}", out.display()))?;
    for name in &stale {
        let path = out.join(name);
        std::fs::remove_file(&path).with_context(|| format!("cannot remove {}", path.display()))?;
        eprintln!(
            "removed {name}: the earlier export's registry for a tool this export does not \
             write"
        );
    }
    std::fs::create_dir_all(out)?;
    for (tool, (json, _)) in &registries {
        let path = out.join(format!("{tool}.json"));
        std::fs::write(&path, serde_json::to_vec_pretty(json)?)?;
        println!("wrote {}", path.display());
    }
    write_export_stamp(out, &target, "bazel-registry")?;
    Ok(())
}

/// One payload lifted out of a verified layer, ready for an export adapter.
struct VerifiedPayload {
    name: String,
    version: String,
    /// The SIGNED digest, `sha256:<hex>`, re-checked against these bytes.
    digest: String,
    bytes: Vec<u8>,
    /// The entry's signed annotations, carried through so an adapter can read
    /// the producer's declarations rather than guess them. `export-sdk` needs
    /// `eu.pulseengine.varve.sdk.prefix` (REQ-SDK-001 clause 4), and a budget
    /// recovered from anywhere but the signature would not be attributable.
    annotations: std::collections::BTreeMap<String, String>,
}

impl VerifiedPayload {
    /// One signed annotation, by name.
    fn annotation(&self, key: &str) -> Option<&str> {
        self.annotations.get(key).map(String::as_str)
    }
}

/// Collect the entries of one KIND out of ONE already-verified installed layer.
/// The shared front-half of every export adapter: the layer was verified by
/// `export_target` (or, for a composed layer, against its own realm's root),
/// and each blob is still re-hashed against its signed digest before it can
/// leave the store. Shared so the `crate` and `vsix` paths cannot drift apart
/// on the part that matters — which bytes are allowed out.
fn payloads_of_layer(
    store: &Store,
    entry: &varve_core::store::InstalledLayer,
    want: varve_core::PayloadKind,
) -> anyhow::Result<Vec<VerifiedPayload>> {
    let payload = std::fs::read(entry.root.join("layer.json"))?;
    let manifest = varve_core::LayerManifest::parse(&payload)?;
    let kind = want.as_str();

    let mut found = Vec::new();
    let host = varve_core::host_platform();
    for e in &manifest.entries {
        if e.kind().map_err(|err| anyhow::anyhow!(err.to_string()))? != want {
            continue;
        }
        // Only the payloads THIS host has. `install` platform-filters what it
        // lays down, so walking every platform's entry meant resolving a
        // foreign entry to the one on-disk file — the payload path is
        // name/version and carries no platform — and then comparing the host's
        // bytes against that entry's signed digest. The mismatch was real and
        // the conclusion was wrong: it reported tampering for a payload that
        // was simply built for another machine. Latent for every per-platform
        // non-tool payload; found by depositing spar's per-platform .vsix set.
        if !varve_core::platform::entry_matches(
            e.annotations
                .get(varve_core::platform::ANN_PLATFORM)
                .map(String::as_str),
            &host,
        ) {
            continue;
        }
        let name = e
            .annotations
            .get("eu.pulseengine.tool")
            .with_context(|| format!("{kind} entry missing its name annotation"))?;
        let version = e
            .annotations
            .get("eu.pulseengine.tool.version")
            .with_context(|| format!("{kind} entry missing its version annotation"))?;
        // Locate by ENTRY, not by name: a layer may hold several versions of
        // one payload, each under its own path, and `serde@1.0.200` must export
        // its OWN bytes rather than whichever version landed last
        // (REQ-STORE-002 clause 5).
        let bytes_path = store.entry_path(entry, e).with_context(|| {
            format!("{kind} '{name}' version {version} is not present in the store")
        })?;
        let bytes = std::fs::read(&bytes_path)?;
        // Defense in depth: re-hash the on-disk bytes against the signed digest
        // ourselves, regardless of platform filtering, so what we export is the
        // exact bytes the trust root anchored.
        if varve_core::manifest_digest(&bytes) != e.digest {
            bail!(
                "{kind} '{name}' version {version} on-disk bytes do not match the signed \
                 digest {}",
                e.digest
            );
        }
        found.push(VerifiedPayload {
            name: name.clone(),
            version: version.clone(),
            digest: e.digest.clone(),
            bytes,
            annotations: e.annotations.clone(),
        });
    }
    Ok(found)
}

/// Collect the entries of one KIND out of EVERY layer in the composition
/// (REQ-COMPOSEEXPORT-001 clause 1), applying the payload collision rule —
/// which is not the tool rule (clause 2).
fn collect_verified_payloads(
    layers: &[varve_core::compose::ComposedLayer],
    want: varve_core::PayloadKind,
) -> anyhow::Result<Vec<VerifiedPayload>> {
    let kind = want.as_str();
    let mut offered = Vec::new();
    for l in layers {
        for p in payloads_of_layer(&l.store, &l.entry, want)? {
            offered.push((
                varve_core::compose::PayloadOrigin {
                    name: p.name.clone(),
                    version: p.version.clone(),
                    digest: p.digest.clone(),
                    realm: l.realm.clone(),
                    layer: l.entry.layer.to_string(),
                },
                p,
            ));
        }
    }
    let kept =
        varve_core::compose::union_payloads(offered).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    if kept.is_empty() {
        let root = &layers[0].entry;
        if layers.len() > 1 {
            bail!(
                "nothing exported — layer {} and the {} layer(s) it composes carry no `{kind}` \
                 entries",
                root.layer,
                layers.len() - 1
            );
        }
        bail!(
            "nothing exported — layer {} carries no `{kind}` entries",
            root.layer
        );
    }
    Ok(kept.into_iter().map(|(_, p)| p).collect())
}

/// Collect the verified `crate`-kind entries of a whole composition as
/// CrateEntry values — the shared front-half of every Cargo-facing export.
fn collect_verified_crates(
    layers: &[varve_core::compose::ComposedLayer],
) -> anyhow::Result<Vec<varve_core::crateexport::CrateEntry>> {
    let mut crates = Vec::new();
    for p in collect_verified_payloads(layers, varve_core::PayloadKind::Crate)? {
        let cksum = p
            .digest
            .strip_prefix("sha256:")
            .with_context(|| format!("crate '{}' digest is not sha256:<hex>", p.name))?
            .to_string();
        crates.push(varve_core::crateexport::CrateEntry {
            name: p.name,
            version: p.version,
            cksum,
            bytes: p.bytes,
        });
    }
    Ok(crates)
}

/// One line telling the reader how many layers an export actually covered
/// (REQ-COMPOSEEXPORT-001 clause 3). A composed export that says nothing is
/// indistinguishable from an export that silently followed only the root.
fn report_composition(layers: &[varve_core::compose::ComposedLayer]) {
    if layers.len() < 2 {
        return;
    }
    println!("following the composition: {} layers —", layers.len());
    for l in layers {
        println!(
            "  {} {} (verified against realm '{}')",
            l.entry.layer, l.entry.digest, l.realm
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn keygen(out: &std::path::Path, public: Option<&std::path::Path>) -> anyhow::Result<()> {
    // Refuse to clobber: a signing key is not something to overwrite by accident.
    if out.exists() {
        bail!(
            "{} already exists — refusing to overwrite a signing key. Move it aside first.",
            out.display()
        );
    }
    if let Some(p) = public
        && p.exists()
    {
        bail!(
            "{} already exists — refusing to overwrite a published trust root. \
             Re-print it instead with `varve pubkey <key>`, or choose another path.",
            p.display()
        );
    }
    let (secret, pub_hex) = varve_core::keys::generate();

    std::fs::write(out, format!("{secret}\n"))
        .with_context(|| format!("cannot write {}", out.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Owner-only from the moment it exists.
        std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o600))?;
    }
    match public {
        Some(p) => {
            std::fs::write(p, format!("{pub_hex}\n"))
                .with_context(|| format!("cannot write {}", p.display()))?;
            println!(
                "signing key -> {} (KEEP SECRET, mode 0600)\npublic half -> {}\n\n\
                 Consumers pin the public half as a realm's trust-root:\n\n  \
                 [realm.<your-realm>]\n  registry   = \"oci://<your registry>\"\n  \
                 trust-root = \"{pub_hex}\"\n\n\
                 Sign layers with: varve deposit --key {} …",
                out.display(),
                p.display(),
                out.display()
            );
        }
        None => {
            println!(
                "signing key -> {} (KEEP SECRET, mode 0600)\n\n\
                 Its public half — what consumers pin as a realm's trust-root:\n\n  {pub_hex}\n\n\
                 Re-print it any time with: varve pubkey {}",
                out.display(),
                out.display()
            );
        }
    }
    Ok(())
}

fn pubkey(key: &std::path::Path) -> anyhow::Result<()> {
    let text = std::fs::read_to_string(key)
        .with_context(|| format!("cannot read signing key {}", key.display()))?;
    let public = varve_core::keys::public_from_secret(&text, &key.display().to_string())?;
    // Bare on stdout, so it composes: trust-root = "$(varve pubkey root.key)"
    println!("{public}");
    Ok(())
}

/// `layer.toml` → the assembler's environment (REQ-LAYERREPO-001).
///
/// Nothing here is trusted work: the output is consumed by the assembler, which
/// verifies every byte it downloads regardless of what named it. What this must
/// not do is translate a manifest INEXACTLY — a dropped tool or a truncated
/// version produces a layer that signs and verifies while carrying the wrong
/// contents, so `layerspec` refuses rather than approximates.
fn layer_spec(manifest: &std::path::Path, json: bool) -> anyhow::Result<()> {
    let text = std::fs::read_to_string(manifest).with_context(|| {
        format!(
            "cannot read layer manifest {}. This is the realm's own \
             `layer.toml` — see `varve docs layer-repo`.",
            manifest.display()
        )
    })?;
    let parsed = varve_core::layerspec::parse_layer_manifest(&text)
        .with_context(|| format!("in {}", manifest.display()))?;
    let env = varve_core::layerspec::assembler_env(&parsed)
        .with_context(|| format!("in {}", manifest.display()))?;
    if json {
        // The same values, as an object. `layer-spec` is tagged (CI), and a
        // pipeline must never have to scrape prose to drive one
        // (REQ-CIGATE-001 clause 2) — even when the prose is already
        // KEY=value, since that shape exists for `$GITHUB_ENV`, not for
        // programs.
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "tarball_tools": env.layer_tools,
                "wsc_version": env.wsc_version,
                "vsix_packages": env.vsix_packages,
                "realm": env.realm,
                "channel": env.channel,
                "registry": env.registry,
                "varve_version": env.varve_version,
            }))?
        );
    } else {
        print!("{}", env.render());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sign_attestation(
    store: &Store,
    layer: Option<&str>,
    kind: &str,
    file: &std::path::Path,
    producer: &str,
    key: &std::path::Path,
    key_id: Option<&str>,
    delegation: Option<&std::path::Path>,
    out: &std::path::Path,
    attach_to: Option<&std::path::Path>,
    json: bool,
) -> anyhow::Result<()> {
    let kind: varve_core::attest::AttestationKind = kind.parse()?;
    // Trust first, as everywhere: binding an attestation to a layer we cannot
    // verify would assert an association we have no basis for.
    let target = export_target(store, layer)?;
    let entry = target.entry;
    let bytes = std::fs::read(file)
        .with_context(|| format!("cannot read attestation {}", file.display()))?;
    // A MIXED toolchain's attestation records the overrides it was made
    // under, signed with the rest (REQ-OVERRIDE-001 clause 3, DD-043 (6)).
    let st = varve_core::attest::statement(
        &entry.layer.to_string(),
        &entry.digest,
        kind,
        &bytes,
        producer,
    )
    .with_ambient_tools(ambient_policy())
    .with_overrides(target.overrides.clone());
    let signer = role_signer(key, key_id, delegation, varve_core::keyroles::Role::Layer)?;
    let key_id = signer.realm_key_id();
    let key_id = key_id.as_str();
    let envelope = varve_core::attest::sign_with(&st, &signer)?;
    std::fs::write(out, &envelope).with_context(|| format!("cannot write {}", out.display()))?;
    // Carriage (REQ-ATTEST-002): both blobs go into the layout as referrer
    // entries — the statement AND the attested bytes verbatim. Carrying only
    // the statement would put a claim on the far side of the air gap with
    // nothing to check it against.
    if let Some(layout) = attach_to {
        varve_core::attestcarry::attach(layout, envelope.as_bytes(), &bytes).with_context(
            || {
                format!(
                    "cannot attach the attestation to layout {}",
                    layout.display()
                )
            },
        )?;
    }
    let mut human = format!(
        "signed a {kind} attestation statement by {producer} -> {out}\n\
         \u{20}\u{20}attestation digest : {adigest}\n\
         \u{20}\u{20}bound to layer     : {layer} ({ldigest})\n\
         varve vouches that these bytes accompany this layer; what {producer} claims is \
         {producer}'s to prove.{mixed}",
        mixed = if st.overrides.is_empty() {
            String::new()
        } else {
            format!(
                "\n\u{20}\u{20}MIXED toolchain   : {}",
                varve_core::overrides::env_value(&st.overrides)
            )
        },
        out = out.display(),
        adigest = st.digest,
        layer = entry.layer,
        ldigest = st.layer_manifest_digest,
    );
    if let Some(layout) = attach_to {
        human.push_str(&format!(
            "\nattached to layout {} as referrer artifacts — the statement AND the bytes, so it \
             travels with the layer through a registry push, `varve archive`, and an offline \
             install",
            layout.display()
        ));
    }
    report(
        json,
        &human,
        serde_json::json!({
            "command": "sign-attestation",
            "kind": kind.to_string(),
            "producer": producer,
            "attestation_digest": st.digest,
            "layer": entry.layer.to_string(),
            "layer_manifest_digest": st.layer_manifest_digest,
            "state": varve_core::overrides::state(&st.overrides),
            "overrides": st.overrides,
            "key_id": key_id,
            "out": out.display().to_string(),
            "attached_to": attach_to.map(|l| l.display().to_string()),
        }),
    );
    Ok(())
}

fn check_attestation(
    store: &Store,
    statement: &std::path::Path,
    file: &std::path::Path,
) -> anyhow::Result<()> {
    let ctx = project_ctx(store)?;
    let trust = ctx_trust(&ctx)?;
    // VERIFY THE LAYER, not just the statement. Clean-room review found this
    // reporting "attestation OK" over a tampered tool binary and a forged
    // layer.json — states `varve verify` rejects. Both values this command
    // then prints and joins on (the layer identity and its digest) are local
    // labels: InstalledLayer.digest is the store DIRECTORY NAME and .layer is
    // parsed from layer.json, neither authenticated until verify_installed
    // re-checks the retained envelope. This is the command a disconnected
    // consumer runs; it must not be the one that trusts unverified local state.
    let target = export_target(store, None)?;
    let entry = target.entry;
    let envelope = std::fs::read(statement)
        .with_context(|| format!("cannot read statement {}", statement.display()))?;
    let bytes = std::fs::read(file)
        .with_context(|| format!("cannot read attestation {}", file.display()))?;
    // 1. The statement must verify against the pinned root — offline.
    let st = varve_core::attest::verify_statement(&envelope, &trust)?;
    // 2. …and it must actually describe THESE bytes and THIS layer.
    varve_core::attest::check(&st, &bytes, &entry.digest, &entry.layer.to_string())?;
    // 3. …and it must describe THIS toolchain (REQ-OVERRIDE-001, DD-043 (6)):
    // evidence about the pure pin does not describe a MIXED project, nor
    // evidence about one mix another.
    if let Some(why) = varve_core::overrides::mismatch(&st.overrides, &target.overrides) {
        bail!(
            "this attestation does not describe this project's toolchain: {why}. A MIXED \
             toolchain is attested only by a statement that records the same overrides — \
             re-sign it with `varve sign-attestation` in this project."
        );
    }
    println!(
        "attestation OK: a {kind} document produced by {producer}, {n} bytes\n\
         \u{20}\u{20}attestation digest : {adigest}\n\
         \u{20}\u{20}bound to layer     : {layer} ({ldigest})\n\
         note: varve verified the ASSOCIATION and the bytes' integrity, and re-verified the \
         layer itself. Any claim {producer} makes INSIDE the document is verified with \
         {producer}'s own key, not this one.{ambient}{mixed}",
        ambient = ambient_sentence(&st.ambient_tools, "the signing session"),
        mixed = if st.overrides.is_empty() {
            String::new()
        } else {
            format!(
                "\nMIXED toolchain: the statement records, and this project has, {}",
                varve_core::overrides::env_value(&st.overrides)
            )
        },
        kind = st.kind,
        producer = st.producer,
        n = bytes.len(),
        adigest = st.digest,
        layer = entry.layer,
        ldigest = st.layer_manifest_digest,
    );
    Ok(())
}

fn sbom_cmd(
    store: &Store,
    layer: Option<&str>,
    format: &str,
    out: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    let format: varve_core::sbom::SbomFormat =
        format.parse().map_err(|e: String| anyhow::anyhow!(e))?;
    // Trust first: an SBOM for a layer we cannot verify would describe bytes
    // nobody vouched for — worse than none, because it looks authoritative.
    let target = export_target(store, layer)?;
    // An SBOM describes ONE signed manifest. For a MIXED toolchain
    // (REQ-OVERRIDE-001) the pinned layer's would list a tool that does not
    // run here, so the project's own SBOM is refused rather than written as
    // the pinned layer's; each layer's is available by name.
    if !target.overrides.is_empty() {
        bail!(
            "this project's toolchain is MIXED ({}): an SBOM transcribes one signed layer, and \
             the pinned layer's would describe a tool this project does not run. Ask for each \
             layer by name — `varve sbom --layer {}` and `varve sbom --layer <override layer>` \
             — and ship both.",
            varve_core::overrides::env_value(&target.overrides),
            target.entry.layer
        );
    }
    let entry = target.entry;
    let payload = std::fs::read(entry.root.join("layer.json"))?;
    let manifest = varve_core::LayerManifest::parse(&payload)?;
    // The root that verified the layer names its author — never the caller's
    // local realm alias, which would make the same signed manifest emit
    // different bytes in different projects (REQ-SBOMFIELDS-001 clause 7).
    let doc = varve_core::sbom::emit(
        &manifest,
        &entry.digest,
        format,
        target.verifier.public_key(),
    );
    match out {
        Some(path) => {
            std::fs::write(path, &doc)
                .with_context(|| format!("cannot write {}", path.display()))?;
            // Count what was WRITTEN, from the document itself — not what we
            // expected to write. A count taken from the input can disagree
            // with the file just produced, which is exactly the kind of small
            // lie an SBOM must not tell.
            let written = serde_json::from_str::<serde_json::Value>(&doc)
                .ok()
                .and_then(|v| v["components"].as_array().map(|a| a.len()))
                .unwrap_or_default();
            println!(
                "wrote an SBOM for layer {} ({written} component(s), from {} signed entries) to \
                 {} — transcribed from the signed manifest, not scanned",
                entry.layer,
                manifest.entries.len(),
                path.display()
            );
        }
        None => println!("{doc}"),
    }
    Ok(())
}

/// An export directory, created if needed, resolved to an absolute path for
/// the MESSAGES varve prints — a line telling the reader where the export went
/// has to be pasteable from another shell.
///
/// Nothing absolute reaches the generated `.cargo/config.toml` any more: Cargo
/// resolves a relative `local-registry` against the directory that holds
/// `.cargo/`, so the export carries a bare subdirectory name and two exports of
/// one layer are byte-identical (REQ-REPRO-001 clause 1).
fn absolute_export_dir(out: &std::path::Path) -> anyhow::Result<std::path::PathBuf> {
    std::fs::create_dir_all(out).with_context(|| format!("cannot create {}", out.display()))?;
    out.canonicalize()
        .with_context(|| format!("cannot resolve {} to an absolute path", out.display()))
}

fn export_cargo(store: &Store, layer: Option<&str>, out: &std::path::Path) -> anyhow::Result<()> {
    let target = export_target(store, layer)?;
    let layers = composition_for_export(&target)?;
    report_composition(&layers);
    let out = &absolute_export_dir(out)?;
    let crates = collect_verified_crates(&layers)?;
    let registry_dir = out.join(varve_core::crateexport::REGISTRY_SUBDIR);
    let n = varve_core::crateexport::export_local_registry(&crates, &registry_dir)?;
    let cargo_dir = out.join(".cargo");
    std::fs::create_dir_all(&cargo_dir)?;
    let config = cargo_dir.join("config.toml");
    std::fs::write(
        &config,
        varve_core::crateexport::cargo_config_toml(varve_core::crateexport::REGISTRY_SUBDIR),
    )?;
    println!(
        "exported {n} verified crate(s) to a local registry at {} — the generated {} names \
         `{}` RELATIVE to {}, which is where Cargo resolves it from, so export straight into \
         your project root (`--out .`) or copy the whole directory; then `cargo build --offline`",
        registry_dir.display(),
        config.display(),
        varve_core::crateexport::REGISTRY_SUBDIR,
        out.display(),
    );
    // REQ-NOSILENT-001 clause 2. Until v0.27.0 the index carried "deps":[] and
    // "features":{} for every crate, and the worst observed outcome was a
    // build that exits 0 having compiled everything featureless — not a
    // failure anyone would notice. That is fixed, but the index is only ever
    // as good as what each `.crate` declares, and a registry index cannot
    // express everything a vendor directory can. Say which one is stronger,
    // on every run, rather than closing with an instruction to run the very
    // build that can succeed while being wrong.
    println!(
        "  the index is derived from each .crate's own Cargo.toml. If a build resolves \
         differently than you expect, `varve export-crates-vendor` sidesteps index \
         resolution entirely by vendoring the sources — it is the stronger of the two."
    );
    write_export_stamp(out, &target, "cargo")?;
    Ok(())
}

fn export_bazel_distdir(
    store: &Store,
    layer: Option<&str>,
    out: &std::path::Path,
) -> anyhow::Result<()> {
    let target = export_target(store, layer)?;
    let layers = composition_for_export(&target)?;
    report_composition(&layers);
    let crates = collect_verified_crates(&layers)?;
    let n = varve_core::crateexport::export_distdir(&crates, out)?;
    println!(
        "wrote {n} verified .crate tarball(s) to the Bazel distdir {} — with a pre-generated \
         crate_universe output, `bazel build --distdir={}` resolves them offline by sha256",
        out.display(),
        out.display()
    );
    write_export_stamp(out, &target, "bazel-distdir")?;
    Ok(())
}

/// `varve export-vsix --out D` (REQ-VSIX-001 clause 3): lay the layer's
/// verified `.vsix` files out under names `code --install-extension` consumes
/// directly, and stamp the directory so `varve verify --export D` catches the
/// pin moving on without the export.
fn export_vsix(store: &Store, layer: Option<&str>, out: &std::path::Path) -> anyhow::Result<()> {
    let target = export_target(store, layer)?;
    let layers = composition_for_export(&target)?;
    report_composition(&layers);
    // Absolute, because the whole point of the printed line is that it can be
    // pasted into a different shell in a different directory.
    let out = &absolute_export_dir(out)?;
    let extensions: Vec<varve_core::VsixEntry> =
        collect_verified_payloads(&layers, varve_core::PayloadKind::Vsix)?
            .into_iter()
            .map(|p| varve_core::VsixEntry {
                name: p.name,
                version: p.version,
                bytes: p.bytes,
            })
            .collect();
    let n = varve_core::export_vsix(&extensions, out)?;
    println!(
        "exported {n} verified VS Code extension(s) to {} — install them with:",
        out.display()
    );
    // Every file, named: an extension is installed one at a time, and the
    // reader needs the exact argument, not a glob they have to expand.
    for e in &extensions {
        println!(
            "  code --install-extension {}",
            out.join(varve_core::vsixexport::vsix_file_name(&e.name, &e.version))
                .display()
        );
    }
    write_export_stamp(out, &target, "vsix")?;
    Ok(())
}

/// `varve export-wit` — compose a WIT package and its dependencies.
///
/// REQ-WIT-001 clause 3. The layer carries WIT packages flat, one per
/// `namespace:name@version`; this writes the one asked for plus its
/// transitive closure into the layout `wkg`'s local backend reads. Offline:
/// every package comes from the verified store.
fn export_wit(
    store: &Store,
    layer: Option<&str>,
    out: &std::path::Path,
    package: &str,
    registry: Option<&str>,
) -> anyhow::Result<()> {
    use varve_core::witclosure::{PackageIdent, PackageIndex};

    let target = export_target(store, layer)?;
    let layers = composition_for_export(&target)?;
    report_composition(&layers);
    let out = &absolute_export_dir(out)?;

    let root: PackageIdent = package
        .parse()
        .map_err(|e: varve_core::witclosure::WitClosureError| anyhow::anyhow!(e.to_string()))?;

    // Index every `wit` payload the composition offers, keyed by the identity
    // in its OWN BYTES rather than by the name the manifest gave it — the
    // package says what it is, and a manifest that disagrees is the thing
    // worth catching, not worth trusting.
    let payloads = collect_verified_payloads(&layers, varve_core::PayloadKind::Wit)?;
    let mut index = PackageIndex::new();
    let mut bytes_by_ident: std::collections::BTreeMap<String, Vec<u8>> = Default::default();
    for p in &payloads {
        let ident = index
            .insert_binary(&p.bytes)
            .map_err(|e| anyhow::anyhow!("payload '{}': {e}", p.name))?;
        bytes_by_ident.insert(ident.as_str().to_string(), p.bytes.clone());
    }
    if index.is_empty() {
        anyhow::bail!(
            "this layer carries no `wit` payload, so there is nothing to compose — \
             `varve inspect` lists what it does carry"
        );
    }

    let closure = varve_core::witclosure::closure(&index, &root)
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let report = varve_core::witexport::export(&closure, &root, out, &|i: &PackageIdent| {
        bytes_by_ident.get(i.as_str()).cloned()
    })
    .map_err(|e| anyhow::anyhow!(e.to_string()))?;

    println!(
        "exported {} package(s) for {} to {}",
        report.written.len(),
        report.root,
        out.display()
    );
    for w in &report.written {
        println!("  {w}");
    }
    write_export_stamp(out, &target, varve_core::ExportKind::Wit.as_str())?;
    // The stanza is PRINTED, never written: varve does not edit a consumer's
    // tool configuration, and the registry name is theirs because it is what
    // their wkg.toml or build rule already refers to.
    if let Some(reg) = registry {
        println!("\nwkg configuration for this tree — add to your wkg config:\n");
        print!("{}", varve_core::witexport::wkg_stanza(reg, out));
    }
    Ok(())
}

/// `varve export-docs --out D` (REQ-LAYERDOCS-001): write the layer's verified
/// documentation somewhere readable.
///
/// What each document IS comes from its SIGNED annotation, never from the
/// asset's name. A format inferred from an extension would usually be right,
/// which is exactly what makes the wrong case arrive as a puzzle rather than
/// an error.
fn export_docs(
    store: &Store,
    layer: Option<&str>,
    out: &std::path::Path,
    select: Option<&str>,
    documents_of: Option<&str>,
) -> anyhow::Result<()> {
    use varve_core::docsexport::DocsPayload;

    let target = export_target(store, layer)?;
    let layers = composition_for_export(&target)?;
    report_composition(&layers);
    let out = &absolute_export_dir(out)?;

    let payloads: Vec<DocsPayload> =
        collect_verified_payloads(&layers, varve_core::PayloadKind::Docs)?
            .into_iter()
            .map(|p| {
                DocsPayload::from_signed(&p.annotations, p.bytes)
                    .map_err(|e| anyhow::anyhow!(e.to_string()))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;

    let chosen = match documents_of {
        Some(asked) => varve_core::docsexport::select_for(&payloads, asked),
        None => varve_core::docsexport::select(&payloads, select),
    }
    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let report =
        varve_core::docsexport::export(chosen, out).map_err(|e| anyhow::anyhow!(e.to_string()))?;

    let label = chosen.title.as_deref().unwrap_or(&chosen.name);
    println!(
        "exported {label} {} ({}) to {} — {} file(s), {} director(y/ies)",
        chosen.version,
        chosen.format.as_str(),
        out.display(),
        report.files,
        report.dirs
    );
    match &report.entry_path {
        Some(entry) => {
            println!("  start here: {entry}");
            // Saying WHY beats leaving someone to discover that half the
            // diagrams are missing: mermaid fetches its own assets, and
            // `file://` blocks that.
            if chosen.format.is_tree() {
                println!(
                    "  this document fetches assets at runtime, which file:// blocks — \
                     serve it rather than opening the file directly:"
                );
                println!("    varve-serve --dir {}", out.display());
            }
        }
        None => println!("  (this document declares no entry point)"),
    }
    write_export_stamp(out, &target, "docs")?;
    Ok(())
}

/// `varve export-sdk --out D` (REQ-SDK-001 clause 3): materialise the layer's
/// verified tree payload under D, relocated from the prefix its producer signed
/// to D itself, and stamp the directory so `varve verify` catches the pin moving
/// on without the export.
///
/// The relocation budget comes from the SIGNED annotation, never from the
/// archive's contents or from a flag: a consumer able to name a longer prefix
/// could talk varve into patching a path that does not fit the interpreter
/// field, which is a tree of binaries that fail to exec with no explanation.
fn export_sdk(
    store: &Store,
    layer: Option<&str>,
    out: &std::path::Path,
    select: Option<&str>,
) -> anyhow::Result<()> {
    let target = export_target(store, layer)?;
    let layers = composition_for_export(&target)?;
    report_composition(&layers);
    let mut trees = collect_verified_payloads(&layers, varve_core::PayloadKind::Sdk)?;
    if let Some(name) = select {
        trees.retain(|p| p.name == name);
        if trees.is_empty() {
            bail!(
                "layer {} carries no `sdk` payload named '{name}'",
                target.entry.layer
            );
        }
    }
    // One destination is patched into ONE tree. Two trees relocated into the
    // same directory would overwrite each other's files and produce a hybrid
    // that hashes to nothing anyone signed, so ambiguity is refused BY NAME —
    // with the flag that resolves it, because a refusal without a fix is a
    // dead end.
    if trees.len() > 1 {
        let names: Vec<String> = trees
            .iter()
            .map(|p| format!("{}@{}", p.name, p.version))
            .collect();
        bail!(
            "layer {} carries {} `sdk` payloads ({}) and an export relocates ONE tree into \
             --out: the destination path is patched into the binaries, so two of them in one \
             directory would overwrite each other. Name the one you want with \
             `--select <NAME>`.",
            target.entry.layer,
            trees.len(),
            names.join(", ")
        );
    }
    let tree = trees.remove(0);
    // The budget, from inside the signature (clause 4). `collect_verified_payloads`
    // hands back bytes; the prefix is an annotation of the manifest ENTRY, which
    // is why the payload carries its annotations through.
    let built_prefix = tree
        .annotation(varve_core::ANN_SDK_PREFIX)
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("{}", varve_core::SdkExportError::NoBuiltPrefix))
        .with_context(|| {
            format!(
                "sdk '{}' version {} in layer {}",
                tree.name, tree.version, target.entry.layer
            )
        })?;
    // Absolute, because the destination is PATCHED INTO the SDK's binaries: a
    // relative one would resolve against whatever directory a compiler happens
    // to run in.
    let out = &absolute_export_dir(out)?;
    let report = varve_core::export_sdk(&tree.bytes, &built_prefix, out)?;
    println!(
        "exported sdk {}@{} to {} — {} dir(s), {} file(s), {} symlink(s); relocated from {} \
         ({} field(s) patched in place, {} text substitution(s), {} symlink(s) re-pointed)",
        tree.name,
        tree.version,
        out.display(),
        report.dirs,
        report.files,
        report.symlinks,
        built_prefix,
        report.patched_fields,
        report.substitutions,
        report.relocated_symlinks,
    );
    println!(
        "the store keeps the signed archive untouched — what is here is DERIVED and \
         deliberately outside the trust path (REQ-SDK-001 clause 2)"
    );
    // Exactly `ExportKind::Sdk`, not the string "sdk" spelled again: a
    // declaration in varve.toml is compared against this stamp, and a
    // mismatch reports the declared export as never produced at all.
    write_export_stamp(out, &target, varve_core::ExportKind::Sdk.as_str())?;
    Ok(())
}

/// `varve export-zephyr-modules --out D` (REQ-ZMODEXPORT-001): each verified
/// `zephyr-module` of the composition under `D/<name>/`, a CMake script
/// appending them to `ZEPHYR_EXTRA_MODULES`, and a stamp over the lot.
///
/// Every decision — what counts as a module, the name, the dependency closure,
/// what is safe to put in a CMake list — is `varve_core::zephyrmodule`'s, where
/// the mutation gate can reach it. This is plumbing. Nothing is written until
/// every module has been opened and the closure checked, so a refusal leaves
/// no half export behind for `verify --export` to wave through.
fn export_zephyr_modules(
    store: &Store,
    layer: Option<&str>,
    out: &std::path::Path,
    select: Option<&str>,
) -> anyhow::Result<()> {
    let target = export_target(store, layer)?;
    let layers = composition_for_export(&target)?;
    report_composition(&layers);
    // The pip opt-in is read from the SIGNED annotation and re-checked by
    // `prepare`: a layer signed before the deposit rule existed must not export
    // a module that brings Python.
    let payloads: Vec<varve_core::zephyrmodule::ModulePayload> =
        collect_verified_payloads(&layers, varve_core::PayloadKind::ZephyrModule)?
            .into_iter()
            .map(|p| varve_core::zephyrmodule::ModulePayload {
                allow_pip: p
                    .annotation(varve_core::zephyrmodule::ANN_ALLOW_PIP)
                    .map(varve_core::zephyrmodule::allow_pip_from_annotation),
                name: p.name,
                bytes: p.bytes,
            })
            .collect();
    let modules = varve_core::zephyrmodule::prepare(&payloads, select)
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let out = &absolute_export_dir(out)?;
    let report = varve_core::zephyrmodule::export(
        &modules,
        out,
        &target.entry.layer.to_string(),
        &target.entry.digest,
    )
    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    println!(
        "exported {} zephyr module(s) to {} — {} file(s)",
        report.modules.len(),
        out.display(),
        report.files
    );
    for (name, dir) in &report.modules {
        println!("  {name}  {dir}");
    }
    for name in &report.removed {
        println!("  removed {name}  (a module of the previous export this one no longer carries)");
    }
    let script = out.join(varve_core::zephyrmodule::CMAKE_FILE);
    println!(
        "wrote {} — it appends them to ZEPHYR_EXTRA_MODULES; your west.yml is untouched.\n  \
         west build ... -- -C {}\n  or, in a plain CMake build:  include(\"{}\")",
        script.display(),
        script.display(),
        script.display(),
    );
    write_export_stamp(out, &target, varve_core::ExportKind::ZephyrModule.as_str())?;
    Ok(())
}

fn export_crates_vendor(
    store: &Store,
    layer: Option<&str>,
    out: &std::path::Path,
) -> anyhow::Result<()> {
    let target = export_target(store, layer)?;
    let layers = composition_for_export(&target)?;
    report_composition(&layers);
    let out = &absolute_export_dir(out)?;
    let crates = collect_verified_crates(&layers)?;
    let vendor_dir = out.join(varve_core::crateexport::VENDOR_SUBDIR);
    let n = varve_core::crateexport::export_vendor_dir(&crates, &vendor_dir)?;
    let cargo_dir = out.join(".cargo");
    std::fs::create_dir_all(&cargo_dir)?;
    let config = cargo_dir.join("config.toml");
    std::fs::write(
        &config,
        varve_core::crateexport::vendored_config_toml(varve_core::crateexport::VENDOR_SUBDIR),
    )?;
    println!(
        "vendored {n} verified crate(s) to {} — a cargo-vendor tree bare Cargo and Corrosion \
         build against offline; the generated {} names `{}` RELATIVE to {}, so export straight \
         into your project root (`--out .`) or copy the whole directory (rules_rust needs BUILD \
         files on top — not yet emitted, REQ-VENDOR-002)",
        vendor_dir.display(),
        config.display(),
        varve_core::crateexport::VENDOR_SUBDIR,
        out.display(),
    );
    write_export_stamp(out, &target, "crates-vendor")?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn deposit_cmd(
    spec: Option<&std::path::Path>,
    layer: Option<&str>,
    channel: Option<&str>,
    counter: Option<u64>,
    issued_at: &str,
    key: &std::path::Path,
    key_id: Option<&str>,
    delegation: Option<&std::path::Path>,
    out: &std::path::Path,
    tools: &[String],
    json: bool,
    force: bool,
) -> anyhow::Result<()> {
    if let Some(spec_path) = spec {
        let text = std::fs::read_to_string(spec_path)
            .with_context(|| format!("cannot read spec {}", spec_path.display()))?;
        let file_spec = varve_core::parse_deposit_spec(&text)?;
        let base = spec_path.parent().unwrap_or(std::path::Path::new("."));
        let mut deposit_tools = Vec::new();
        for tool in file_spec.tools {
            deposit_tools.push(tool.into_deposit_tool(base)?);
        }
        let includes = file_spec
            .includes
            .into_iter()
            .map(varve_core::deposit::SpecInclude::into_deposit_include)
            .collect();
        return run_deposit(
            &file_spec.layer,
            &file_spec.channel,
            file_spec.counter,
            issued_at,
            key,
            key_id,
            delegation,
            out,
            deposit_tools,
            includes,
            json,
            force,
        );
    }
    let (layer, channel, counter) = (
        layer.context("--layer required without --spec")?,
        channel.context("--channel required without --spec")?,
        counter.context("--counter required without --spec")?,
    );
    let mut deposit_tools = Vec::new();
    for spec in tools {
        let (name_version, path) = spec
            .split_once('=')
            .with_context(|| format!("--tool '{spec}' is not NAME@VERSION=PATH"))?;
        // NAME@VERSION[@PLATFORM]=PATH — platform optional for
        // platform-independent entries; new deposits should stamp it.
        let mut parts = name_version.split('@');
        let name = parts.next().unwrap_or_default();
        let version = parts
            .next()
            .with_context(|| format!("--tool '{spec}' is not NAME@VERSION[@PLATFORM]=PATH"))?;
        let platform = parts.next();
        let bytes =
            std::fs::read(path).with_context(|| format!("cannot read tool binary {path}"))?;
        deposit_tools.push(varve_core::DepositTool {
            name: name.to_string(),
            version: version.to_string(),
            platform: platform.map(str::to_string),
            // `--tool NAME@VERSION[@PLATFORM]=PATH` deposits a plain tool,
            // whose output runs where it ran. A cross-toolchain declares its
            // target in a manifest, not on a command line.
            target: None,
            bytes,
            source: None,
            runner: None,
            kind: None,
            sdk_prefix: None,
            // The `--tool NAME@VERSION=PATH` form deposits a plain tool; a
            // docs payload needs a format, so it comes from a spec file.
            docs_format: None,
            docs_entry: None,
            docs_title: None,
            docs_documents: None,
            zephyr_allow_pip: None,
            libc: None,
        });
    }
    run_deposit(
        layer,
        channel,
        counter,
        issued_at,
        key,
        key_id,
        delegation,
        out,
        deposit_tools,
        // Composition is expressed in a spec file's [[include]] tables; the
        // individual flags deliberately do not grow a way to say it.
        Vec::new(),
        json,
        force,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_deposit(
    layer: &str,
    channel: &str,
    counter: u64,
    issued_at: &str,
    key: &std::path::Path,
    key_id: Option<&str>,
    delegation: Option<&std::path::Path>,
    out: &std::path::Path,
    deposit_tools: Vec<varve_core::DepositTool>,
    includes: Vec<varve_core::deposit::DepositInclude>,
    json: bool,
    force: bool,
) -> anyhow::Result<()> {
    // `deposit` writes an oci-layout DIRECTORY. A registry-shaped --out used to
    // report success while creating a local directory literally named
    // `./oci:/ghcr.io/...` (REQ-PRODUCER-001).
    let out_str = out.to_string_lossy();
    if let Some(scheme) = out_str.split_once("://").map(|(s, _)| s.to_string()) {
        bail!(
            "--out {out_str} looks like a {scheme} registry reference, but deposit writes a \
             LOCAL oci-layout directory. Deposit to a directory, then push that directory to \
             the registry with your OCI client (e.g. `oras cp --from-oci-layout <dir>:<tag> \
             {out_str}`)."
        );
    }
    // The depositor signs as LAYER (REQ-KEYROLES-001): a delegated key that is
    // not a LAYER key, and the realm root itself, are refused before the layout
    // is touched. Deposit writes no baseline line-status (that is
    // `attach-status`, refused in a roles realm).
    let signer = role_signer(key, key_id, delegation, varve_core::keyroles::Role::Layer)?;
    let key_id = signer.realm_key_id();
    let key_id = key_id.as_str();
    let spec = varve_core::DepositSpec {
        includes,
        layer: layer.parse()?,
        channel: channel.to_string(),
        counter,
        issued_at: issued_at.to_string(),
        tools: deposit_tools,
    };
    let entries = spec.tools.len();
    let includes = spec.includes.len();
    let channel = spec.channel.clone();
    let issued_at = spec.issued_at.clone();
    // REQ-NODESTROY-001: refuses by default when `out` already carries
    // referrers. `--force` is the deliberate override, and the refusal names
    // it — so the flag has to exist, or the message is telling the operator to
    // run something clap will reject.
    let outcome = varve_core::deposit::deposit_with_signer(
        &spec,
        &signer,
        out,
        &varve_core::DepositOptions { force },
    )?;
    report(
        json,
        &format!(
            "deposited layer {} (counter {}) {} at {}",
            outcome.layer,
            outcome.counter,
            outcome.digest,
            out.display()
        ),
        // `manifest_digest` is the field a pipeline came here for: it is what
        // a pin records, what a `[[include]]` names, and what an attestation
        // binds to. It used to be recoverable only by cutting an English
        // sentence apart on spaces.
        serde_json::json!({
            "command": "deposit",
            "layer": outcome.layer.to_string(),
            "channel": channel,
            "counter": outcome.counter,
            "issued_at": issued_at,
            "manifest_digest": outcome.digest,
            "entries": entries,
            "includes": includes,
            "key_id": key_id,
            "out": out.display().to_string(),
        }),
    );
    Ok(())
}

fn archive(
    store: &Store,
    layer: &str,
    dest: &std::path::Path,
    platform: Option<String>,
    force: bool,
    allow_no_status: bool,
) -> anyhow::Result<()> {
    let platform = platform.unwrap_or_else(varve_core::host_platform);
    // Use the PROJECT'S store. `archive` filtered the ambient top-level core,
    // so for a realm-pinned layer it reported "not installed" while `list`,
    // `verify`, `which`, `run` and `sbom` all resolved it — and its corrective
    // advice (`varve install`) was a no-op loop. That takes out the offline
    // path, which is varve's whole thesis (REQ-STORE-001).
    let store = match project_ctx(store) {
        Ok(ctx) => ctx.store,
        Err(_) => store.clone(),
    };
    let wanted: varve_core::LayerId = layer.parse()?;
    let matching: Vec<_> = store
        .list()?
        .into_iter()
        .filter(|entry| entry.layer == wanted)
        .collect();
    let entry = match matching.len() {
        0 => bail!(
            "layer {layer} is not installed — run `varve install` in a project pinning it, then archive"
        ),
        1 => matching.into_iter().next().expect("len checked"),
        n => bail!(
            "layer {layer} is installed {n} times under different digests — archive by digest is \
             not supported yet; clean up the core first"
        ),
    };
    let summary = varve_core::export_archive_with_options(
        &store,
        &entry,
        dest,
        &platform,
        &varve_core::ArchiveOptions {
            force,
            allow_no_status,
        },
    )?;
    println!(
        "archived layer {} {} as oci-layout at {}",
        entry.layer,
        entry.digest,
        dest.display()
    );
    // What crossed, and what did not. An archive holds one platform's payloads
    // because that is all this machine installed, and an operator carrying this
    // media to a mixed site has to learn that BEFORE they travel, not from a
    // failed install on the far side of the gap (varve#80).
    println!(
        "  {} payload{} for {}",
        summary.archived,
        if summary.archived == 1 { "" } else { "s" },
        summary.platform
    );
    if !summary.omitted.is_empty() {
        let total: usize = summary.omitted.values().sum();
        let detail = summary
            .omitted
            .iter()
            .map(|(p, n)| format!("{p} ({n})"))
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "  {total} entr{} omitted — this core holds no payload for them: {detail}\n  \
             this archive installs on {} only; for another platform, install and archive the \
             layer there.",
            if total == 1 { "y" } else { "ies" },
            summary.platform
        );
    }
    // REQ-NOSILENT-001 clause 1: loud, on stderr, and it names the consequence
    // rather than the condition. `archive` was already verbose about omitted
    // PLATFORM payloads and silent about this — the inconsistency that hid it.
    if summary.baseline_missing {
        eprintln!(
            "warning: this core cached no baseline line-status for line {}, so the archive \
             carries none. Every consumer of it gets a permanently failing `varve status` and \
             no yank can ever reach them — and an air-gapped consumer cannot ask a registry \
             instead. Install from a source that carries the baseline (a registry, or a layout \
             with one attached) and archive again. Pass --allow-no-status to silence this if \
             you are shipping an archive that is not meant to receive advisories.",
            entry.layer.line()
        );
    }
    Ok(())
}

/// One layer to seed: where it is installed, and what is known of its realm.
struct SeedTarget {
    /// The store partition holding it (a realm's own, for a cross-realm
    /// include) — where its cached status and index are.
    store: Store,
    layer: varve_core::store::InstalledLayer,
    /// `(realm name, signed-index)` when the realm is known here.
    realm: Option<(String, bool)>,
}

/// `varve seed` — REQ-SEED-001.
///
/// Everything that can be refused up front is: the destination, every layer
/// being installed, and a realm's signed-index obligation. What can only fail
/// while exporting (a payload that no longer matches its signed digest, a
/// missing payload or envelope) is caught by staging: every layer is written to
/// a scratch directory inside DIR and moved into place only once all of them
/// succeeded, so a seed is never half there — that fails on the far side of the
/// gap, which is the place this command exists to avoid.
fn seed(
    store: &Store,
    dir: &std::path::Path,
    named: Option<(&str, &str)>,
    platform: Option<String>,
    json: bool,
) -> anyhow::Result<()> {
    let platform = platform.unwrap_or_else(varve_core::host_platform);
    varve_core::seed::check_destination(dir)?;
    let cwd = std::env::current_dir().context("cannot determine working directory")?;

    // 1. Which layers: the roots, then everything they compose.
    let mut queue: Vec<SeedTarget> = Vec::new();
    match named {
        Some((layer, digest)) => {
            let wanted: varve_core::LayerId = layer.parse()?;
            let (holder, entry) = store.find_anywhere(digest)?.with_context(|| {
                format!("layer {layer} {digest} is not installed in this store — nothing to seed")
            })?;
            if entry.layer != wanted {
                bail!(
                    "{digest} is installed as layer {}, not {layer} — refusing to seed a layer \
                     under a name it does not have",
                    entry.layer
                );
            }
            queue.push(SeedTarget {
                store: holder,
                layer: entry,
                realm: None,
            });
        }
        None => {
            let ctx = project_ctx(store)?;
            let resolved = varve_core::resolve(&ctx.pin, &ctx.store)?;
            let realm = ctx.realm.as_ref().map(|r| (r.name.clone(), r.signed_index));
            // A MIXED toolchain (REQ-OVERRIDE-001) is the pinned layer AND each
            // override's source layer: a store seeded with the pin alone could
            // not resolve this project. Each is seeded as its own layer.
            for o in &resolved.overrides {
                queue.push(SeedTarget {
                    store: ctx.store.clone(),
                    layer: o.layer.clone(),
                    realm: realm.clone(),
                });
            }
            queue.push(SeedTarget {
                store: ctx.store.clone(),
                layer: resolved.layer,
                realm,
            });
        }
    }
    let mut targets: Vec<SeedTarget> = Vec::new();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut missing: Vec<String> = Vec::new();
    let mut visits = 0usize;
    while let Some(current) = queue.pop() {
        if !seen.insert(current.layer.digest.clone()) {
            continue;
        }
        visits += 1;
        if visits > varve_core::compose::MAX_DEPTH * 64 {
            bail!(
                "composition graph has more than {} nodes to visit — refusing to walk further",
                varve_core::compose::MAX_DEPTH * 64
            );
        }
        let bytes = std::fs::read(current.layer.root.join("layer.json"))
            .with_context(|| format!("cannot read layer {}", current.layer.layer))?;
        let view = varve_core::compose::view(&bytes)
            .with_context(|| format!("layer {} does not parse", current.layer.layer))?;
        for inc in &view.includes {
            if seen.contains(&inc.digest) {
                continue;
            }
            let name = inc.layer.clone().unwrap_or_else(|| inc.digest.clone());
            let Some((holder, found)) = current.store.find_anywhere(&inc.digest)? else {
                missing.push(name);
                continue;
            };
            // An include names the realm that vouches for it (`install`
            // refuses one that names none). A realm defined nowhere this project
            // can see states no obligation to check; a realms file that is
            // broken is a refusal, never "unknown".
            let realm = match inc.realm.as_ref() {
                Some(r) => varve_core::seed::realm_obligation(varve_core::resolve_realm(&cwd, r))?,
                None => None,
            };
            queue.push(SeedTarget {
                store: holder,
                layer: found,
                realm,
            });
        }
        targets.push(current);
    }
    if !missing.is_empty() {
        bail!(
            "cannot seed: {} composed layer(s) are not installed in this store: {}. A seed that \
             lacked them would send the other store back to the registry for exactly those. Run \
             `varve install` here first.",
            missing.len(),
            missing.join(", ")
        );
    }

    // 2. Everything that can refuse, before anything is written.
    let mut indexes: Vec<Option<Vec<u8>>> = Vec::new();
    for t in &targets {
        let realm = t.realm.as_ref().map(|(n, req)| (n.as_str(), *req));
        indexes.push(varve_core::seed::read_index(&t.store, &t.layer, realm)?);
    }

    // 3. Write: every layer into staging, then all into place, or none.
    let items: Vec<varve_core::seed::SeedItem<'_>> = targets
        .iter()
        .zip(&indexes)
        .map(|(t, index)| varve_core::seed::SeedItem {
            store: &t.store,
            layer: &t.layer,
            index: index.as_deref(),
        })
        .collect();
    let outcomes = varve_core::seed::write_seed(&items, dir, &platform)?;
    let mut human = String::new();
    let mut machine = Vec::new();
    let mut no_baseline: Vec<String> = Vec::new();
    for (t, out) in targets.iter().zip(&outcomes) {
        human.push_str(&format!(
            "seeded layer {} {}: {} payload{} for {platform}, {}, {}\n  mirror: {}\n",
            t.layer.layer,
            t.layer.digest,
            out.payloads,
            if out.payloads == 1 { "" } else { "s" },
            if out.baseline_missing {
                "no baseline line-status"
            } else {
                "baseline line-status"
            },
            if out.index_carried {
                "signed line index"
            } else {
                "no signed line index"
            },
            out.layout.display()
        ));
        if out.baseline_missing {
            no_baseline.push(t.layer.layer.to_string());
        }
        machine.push(serde_json::json!({
            "layer": t.layer.layer.to_string(),
            "digest": t.layer.digest,
            "realm": t.realm.as_ref().map(|(n, _)| n.clone()),
            "mirror": out.layout.display().to_string(),
            "payloads": out.payloads,
            "omitted": out.omitted,
            "baseline_status": !out.baseline_missing,
            "line_index": out.index_carried,
        }));
    }
    human.push_str(&format!(
        "seeded {} layer(s) into {}\nIn the other store's varve-realms.toml, add each layer's \
         `mirror` path above to the `mirrors` of the realm that signs it. Every document in it is \
         still verified there against that realm's trust root.",
        targets.len(),
        dir.display()
    ));
    report(
        json,
        &human,
        serde_json::json!({
            "command": "seed",
            "dir": dir.display().to_string(),
            "platform": platform,
            "layers": machine,
        }),
    );
    if !no_baseline.is_empty() {
        eprintln!(
            "warning: this store cached no baseline line-status for {}, so the seed carries none: \
             a store seeded from it has no `varve status` for those lines until it reaches the \
             realm's registry.",
            no_baseline.join(", ")
        );
    }
    Ok(())
}

/// Per-project context (REQ-REALM-001): when the pin names a realm, that
/// realm's trust root and store namespace are AUTHORITATIVE — the ambient
/// environment cannot substitute either. Realmless pins keep the legacy
/// layout and the env-configured trust root.
struct ProjectCtx {
    pin: Pin,
    /// `$VARVE_ROOT` itself — NOT this project's realm partition.
    ///
    /// `Realm::effective_root` maps a base root to `<base>/realms/<fingerprint>`,
    /// so it must be given the base every time. Handing it a partition nests
    /// one realm INSIDE another: a transitive install then reports success,
    /// writes the included layers under the composing realm's fingerprint, and
    /// the next command cannot find them because the composition walk looks at
    /// siblings. Keeping the base on the context means a caller cannot reach
    /// for the wrong root without noticing which field it typed.
    base_root: PathBuf,
    /// The directory holding `varve.toml` — what every declared export
    /// destination is relative to (REQ-EXPORTDECL-001 clause 2).
    root: PathBuf,
    store: Store,
    realm: Option<varve_core::Realm>,
}

fn project_ctx(base: &Store) -> anyhow::Result<ProjectCtx> {
    let (pin, root) = load_pin()?;
    match &pin.realm {
        Some(name) => {
            let cwd = std::env::current_dir().context("cannot determine working directory")?;
            let realm = varve_core::resolve_realm(&cwd, name)?;
            let store = Store::at(realm.effective_root(base.root()));
            Ok(ProjectCtx {
                pin,
                base_root: base.root().to_path_buf(),
                root,
                store,
                realm: Some(realm),
            })
        }
        None => Ok(ProjectCtx {
            pin,
            base_root: base.root().to_path_buf(),
            root,
            store: base.clone(),
            realm: None,
        }),
    }
}

/// The context for anything that DISPATCHES a tool — `which`, `run`, and the
/// shims through `run` — refused unless some root in scope vouches for the
/// store it resolves from (REQ-NOPINNOTOOL-001 clause 2).
///
/// A realm brings its own root. A pin that names no realm resolves from the
/// top-level store, and the only thing that ever vouched for those bytes was
/// `VARVE_TRUST_ROOT` at install time. FOUND by the v0.43.0 clean-room review:
/// with it unset, `status` refused while `which` printed a path and `run`
/// executed it — #198's two answers to one question, still alive for
/// realmless pins. Now all of them give `status`'s reason.
fn dispatch_ctx(base: &Store) -> anyhow::Result<ProjectCtx> {
    let ctx = project_ctx(base)?;
    ctx_verifier(&ctx)?;
    Ok(ctx)
}

/// For a pin that names no realm, the layer about to be dispatched must carry
/// a signature from the root in scope — not merely SOME root be configured.
///
/// FOUND by the second v0.43.0 clean-room review: `dispatch_ctx` checked only
/// that VARVE_TRUST_ROOT parsed as a key, so pointing it at any well-formed key
/// let `which` print and `run` execute a layer that `verify` refused. A realm
/// pin needs no such check here: its store directory is keyed by its root's
/// fingerprint, so a different root resolves a different (empty) store. The
/// realmless store is keyed by nothing, which is why the signature is checked
/// instead — the retained envelope only, one signature and one small read, so
/// it stays cheap enough for a shim.
fn vouch_for_dispatch(ctx: &ProjectCtx, layer: &varve_core::InstalledLayer) -> anyhow::Result<()> {
    if ctx.realm.is_some() {
        return Ok(());
    }
    let verifier = ctx_verifier(ctx)?;
    varve_core::verify_retained_envelope(layer, &verifier).with_context(|| {
        format!(
            "layer {} in {} is not vouched for by the root VARVE_TRUST_ROOT names — \
             `varve verify` says the same; point VARVE_TRUST_ROOT at the root that \
             signed it, or reinstall",
            layer.layer,
            ctx.store.root().display()
        )
    })
}

/// [`vouch_for_dispatch`] for EVERY layer a resolution dispatches from: the
/// pinned layer and each override's source layer (REQ-OVERRIDE-001). An
/// override layer in a realmless store is no more vouched for than the pinned
/// one, so it gets the same check.
fn vouch_for_resolved(ctx: &ProjectCtx, resolved: &varve_core::Resolved) -> anyhow::Result<()> {
    vouch_for_dispatch(ctx, &resolved.layer)?;
    for o in &resolved.overrides {
        vouch_for_dispatch(ctx, &o.layer)?;
    }
    Ok(())
}

/// How this project's signatures are judged (REQ-KEYROLES-001): the realm's
/// own trust — its delegation when it declares roles — and, with no realm, the
/// environment's root as a realm that declares none.
fn ctx_trust(ctx: &ProjectCtx) -> anyhow::Result<varve_core::keyroles::RealmTrust> {
    match &ctx.realm {
        Some(realm) => realm_trust(realm),
        None => varve_core::keyroles::RealmTrust::root_only(&trust_root_bytes()?)
            .map_err(|e| anyhow::anyhow!("{e}")),
    }
}

/// A realm's trust. A roles realm whose delegation is missing or refused is an
/// error, never a quiet fallback to the root.
fn realm_trust(realm: &varve_core::Realm) -> anyhow::Result<varve_core::keyroles::RealmTrust> {
    realm.trust().map_err(|e| anyhow::anyhow!("{e}"))
}

/// The trust for THIS working directory, for code that holds no
/// `ProjectCtx`: the realm's root when a project pins one, the environment's
/// only when it does not.
///
/// The fallback is deliberately narrow. A PINNED project resolves through
/// `project_ctx` and any failure there propagates, because a realm's root is
/// authoritative and must not quietly degrade to whatever `VARVE_TRUST_ROOT`
/// happens to say — a malformed realms file, or a varve.toml that exists and
/// cannot be loaded, is an error, not an invitation to trust the ambient
/// environment. Only the ABSENCE of a varve.toml reaches the environment at
/// all.
fn trust_here(base: &Store) -> anyhow::Result<varve_core::keyroles::RealmTrust> {
    let cwd = std::env::current_dir().context("cannot determine working directory")?;
    match discover::find_pin(&cwd) {
        // A pin that EXISTS decides, and one that cannot be loaded is an error
        // naming it (`load_pin` does), never the environment's root in its place.
        Some(_) => ctx_trust(&project_ctx(base)?),
        None => varve_core::keyroles::RealmTrust::root_only(&trust_root_bytes()?)
            .map_err(|e| anyhow::anyhow!("{e}")),
    }
}

fn ctx_verifier(ctx: &ProjectCtx) -> anyhow::Result<varve_core::PinnedKeyVerifier> {
    Ok(varve_core::PinnedKeyVerifier::from_trust(ctx_trust(ctx)?))
}

/// Load the PulseEngine trust root: `$VARVE_TRUST_ROOT` names a file holding
/// the hex-encoded ed25519 root public key. No trust root, no acceptance —
/// there is deliberately no built-in default while the root ceremony is
/// pending.
fn trust_root() -> anyhow::Result<varve_core::PinnedKeyVerifier> {
    varve_core::PinnedKeyVerifier::from_public_key_bytes(&trust_root_bytes()?)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

fn trust_root_bytes() -> anyhow::Result<Vec<u8>> {
    let Some(path) = std::env::var_os("VARVE_TRUST_ROOT") else {
        bail!(
            "no trust root configured.\n\
             \n\
             The zero-config path is a realm: add `realm = \"pulseengine\"` to your \
             varve.toml and commit a varve-realms.toml naming the registry and trust \
             root — then no environment variable is needed and the realm's root is \
             authoritative. The canonical file ships as `varve-realms.toml` with each \
             release (and at pulseengine/varve/trust-roots/).\n\
             \n\
             Or, without a realm, point VARVE_TRUST_ROOT at the published root key \
             (`rolling.pub`, a release asset). See the Getting started section of the \
             README."
        );
    };
    let path = PathBuf::from(path);
    let hex_key = std::fs::read_to_string(&path)
        .with_context(|| format!("cannot read trust root {}", path.display()))?;
    hex_decode(hex_key.trim())
        .with_context(|| format!("trust root {} is not valid hex", path.display()))
}

fn hex_decode(s: &str) -> anyhow::Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("odd length or non-hex characters");
    }
    Ok((0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("checked hex"))
        .collect())
}

/// Today, day-resolution, RFC 3339 — sampled once here at the CLI boundary;
/// everything below treats time as data.
/// Where a layer stands against its stated window, as JSON.
///
/// `null` when no window is stated, so a consumer can tell "not supported any
/// more" from "nobody said" — collapsing those is the whole reason this
/// requirement exists.
fn support_standing_json(support_until: Option<&str>) -> serde_json::Value {
    let Some(until) = support_until else {
        return serde_json::Value::Null;
    };
    match varve_core::support::standing(until, &today_rfc3339()) {
        Ok(varve_core::support::Standing::Supported { days_left }) => serde_json::json!({
            "state": "supported",
            "days_left": days_left,
        }),
        Ok(varve_core::support::Standing::Expired { days_ago }) => serde_json::json!({
            "state": "expired",
            "days_ago": days_ago,
        }),
        Err(e) => serde_json::json!({ "state": "unusable", "detail": e.to_string() }),
    }
}

fn today_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock before 1970")
        .as_secs() as i64;
    let mut days = secs / 86_400;
    // Howard Hinnant's civil_from_days.
    days += 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let doe = days - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T00:00:00Z")
}

/// `varve support-horizon` — the channel's window, capped at the earliest
/// window among the layers this one composes (REQ-SUPPORTUNTIL-001,
/// REQ-COMPOSEWINDOW-001).
///
/// The date alone goes to stdout, as it always has, so a workflow's
/// `SUPPORT_UNTIL="$(varve support-horizon ...)"` keeps working; what bound
/// it goes to stderr, where a deposit log keeps it.
fn support_horizon(
    channel: &str,
    issued_at: &str,
    manifest: Option<&std::path::Path>,
    past_includes: Option<&str>,
    json: bool,
) -> anyhow::Result<()> {
    use varve_core::support::{self, Bound};
    let own = support::horizon(issued_at, channel)?;
    let includes = match manifest {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("cannot read {}", path.display()))?;
            varve_core::layerspec::parse_layer_manifest(&text)
                .with_context(|| format!("{} does not parse", path.display()))?
                .includes
        }
        None => Vec::new(),
    };
    let cwd = std::env::current_dir().context("cannot determine working directory")?;
    // Every realm this checkout defines, opened once: an include's own
    // includes may name any of them (REQ-COMPOSEWINDOW-002 clause 1).
    // The support window is asked of the realms this checkout defines; the
    // environment credential belongs to the one the project pins. Outside a
    // pinned project (or when the pin's primary is not a registry) it is
    // unknown, and no defined realm is offered the credential.
    let pinned_origin = load_pin()
        .ok()
        .and_then(|(pin, _)| pin.realm)
        .and_then(|name| varve_core::resolve_realm(&cwd, &name).ok())
        .and_then(|realm| varve_core::mirror::primary_origin(&realm.sources));
    let realms = DefinedRealms::open(&cwd, pinned_origin.as_deref())?;
    let mut windows = Vec::new();
    for inc in &includes {
        let Some(realm_name) = inc.realm.as_deref() else {
            bail!(
                "include {} names no realm, so no root vouches for its support window",
                inc.digest
            );
        };
        windows.push(support::include_window_deep(
            &realms,
            &inc.digest,
            realm_name,
        )?);
    }
    let capped = support::cap_by_includes(&own, &windows, past_includes, issued_at)?;
    let note = match &capped.bound_by {
        Bound::Own => None,
        Bound::Include { layer, realm } => Some(format!(
            "support capped at {} by included layer {layer} (realm '{realm}'); the {channel} \
             policy alone would say {own}",
            capped.until
        )),
        Bound::PastIncludes { earliest, reason } => Some(format!(
            "support stated past an included layer's window ({earliest}) to {}, because: {reason}",
            capped.until
        )),
    };
    if json {
        let bound_by = match &capped.bound_by {
            Bound::Own => serde_json::json!({ "kind": "own" }),
            Bound::Include { layer, realm } => {
                serde_json::json!({ "kind": "include", "layer": layer, "realm": realm })
            }
            Bound::PastIncludes { earliest, reason } => {
                serde_json::json!({ "kind": "past-includes", "earliest": earliest, "reason": reason })
            }
        };
        println!(
            "{}",
            serde_json::json!({
                "command": "support-horizon",
                "channel": channel,
                "issued_at": issued_at,
                "support_until": capped.until,
                "policy_until": own,
                "bound_by": bound_by,
            })
        );
    } else {
        if let Some(note) = &note {
            eprintln!("{note}");
        }
        println!("{}", capped.until);
    }
    Ok(())
}

/// Fetch one layer a composition names, from the realm that vouches for it.
///
/// The realm decides everything: its registry is where the bytes come from,
/// its trust root is what must have signed them, and its partition is where
/// they land. The composing project's root is never used for an included layer
/// — a realm boundary that bent under composition would not be one.
///
/// Anti-rollback and the realm's signed-index obligation apply exactly as they
/// would to a direct install, because this goes through `install_by_digest`,
/// which goes through `install`. Following a composition is not a way around
/// the checks (REQ-COMPOSEINSTALL-001 clause 3).
fn fetch_included_layer(
    ctx: &ProjectCtx,
    digest: &str,
    layer: Option<&str>,
    realm_name: &str,
    platform: &str,
    now: &str,
    pinned_origin: Option<&str>,
) -> anyhow::Result<varve_core::store::InstalledLayer> {
    let cwd = std::env::current_dir().context("cannot determine working directory")?;
    let realm = varve_core::resolve_realm(&cwd, realm_name).with_context(|| {
        format!(
            "this layer composes a layer from realm '{realm_name}', which is not defined              here — add it to varve-realms.toml so its registry says where the bytes come              from and its trust root says whether they are acceptable"
        )
    })?;
    let trust = realm_trust(&realm)?;
    let verifier = varve_core::PinnedKeyVerifier::from_trust(trust.clone());
    // That realm's partition, as a SIBLING of this project's.
    //
    // `effective_root` maps a BASE root to `<base>/realms/<fingerprint>`, so it
    // takes `ctx.base_root` and never `ctx.store.root()` — the latter is
    // already a partition, and feeding it back in nests the included realm
    // inside the composing one. That failed exactly once, on the first real
    // two-realm composition: install reported "fetched composed layer … from
    // realm 'pulseengine'" and succeeded, and the very next command said the
    // layer was not installed, because the composition walk looks for siblings.
    let store = Store::at(realm.effective_root(&ctx.base_root));
    // An included realm is not the one the project pins: the operator's
    // `$VARVE_REGISTRY_AUTH` reaches it only if it is the same registry origin
    // (varve#312).
    let sources = varve_core::mirror::Mirrors::for_realm_under(
        &realm.name,
        &realm.sources,
        platform,
        pinned_origin,
    )?;
    // The line this digest should turn out to be, from the include that named
    // it: a mirror is refused a first contact BEFORE it is contacted, and a
    // digest alone names no line.
    let expected_line: Result<varve_core::Line, String> = match layer {
        None => Err("the include names no layer".to_string()),
        Some(name) => name
            .parse::<varve_core::LayerId>()
            .map(|id| id.line().clone())
            .map_err(|e| {
                format!("the include's layer name {name:?} is not a valid layer id ({e})")
            }),
    };
    let mut marks = varve_core::HighWaterMarks::load(store.root())?;
    let index = Some(varve_core::IndexPolicy {
        realm: &realm.name,
        trust: &trust,
        required: realm.signed_index,
    });
    let policy = varve_core::InstallPolicy {
        index,
        now,
        staleness_threshold_days: 90,
        platform,
    };
    let outcome = sources
        .attempt(
            |source, is_primary| {
                varve_core::install_by_digest_from(
                    digest,
                    source,
                    &verifier,
                    &store,
                    &mut marks,
                    &policy,
                    if is_primary {
                        varve_core::DigestRole::Primary
                    } else {
                        varve_core::DigestRole::Mirror {
                            expected_line: expected_line.as_ref().map_err(String::clone),
                        }
                    },
                )
            },
            varve_core::InstallError::fails_over,
        )
        .map_err(|failures| sources_failed(&realm.name, failures))?;
    note_mirror_acceptance(
        &sources,
        outcome.layer.line(),
        "this machine's local history for the line",
        outcome.omission_check_skipped,
    );
    store
        .get(&outcome.digest)?
        .context("the fetched layer is not in the store it was installed into")
}

/// `varve outdated` — REQ-LAYERDIFF-001 clause 1.
///
/// Does this realm's line hold a layer newer than the one pinned here? The
/// signal existed only as a line printed while INSTALLING, which is no use to
/// a consumer who does not want to install: they re-ran an install they did
/// not want, or read `varve status`, which answers a different question.
///
/// THE ANSWER COMES FROM THE SIGNED INDEX AND FROM NOTHING ELSE. A registry's
/// `/tags/list` would be easier and is refused: a host that HIDES a layer
/// serves nothing that fails verification, so an unauthenticated listing
/// cannot distinguish "there is nothing newer" from "I am not telling you"
/// (REQ-INDEXAUTH-001). Where the realm publishes no index this says so
/// plainly and reports nothing, because "no newer layer" and "I cannot know"
/// are different answers and collapsing them is the whole failure.
///
/// Nothing is written: not the pin, not the store, not the high-water mark.
/// Asking what would change must never be what changes it (clause 4).
fn outdated(store: &Store, json: bool) -> anyhow::Result<()> {
    let ctx = project_ctx(store)?;
    let pinned = &ctx.pin.layer;
    let line = pinned.line().to_string();

    // A realmless pin has no root that could have signed an index, so there is
    // nothing to verify against and nothing that could be hidden from a check
    // that cannot exist. Said, not guessed at.
    let Some(realm) = ctx.realm.as_ref() else {
        let msg = "this pin names no realm, so no trust root could have signed a line index \
                   — add a realm to the pin and this can be answered";
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                "command": "outdated",
                "line": line,
                "pinned": pinned.to_string(),
                "answerable": false,
                "reason": "no-realm",
                "detail": msg,
                }))
                .expect("report serialises")
            );
        } else {
            println!("cannot answer: {msg}");
        }
        return Ok(());
    };

    let sources = varve_core::mirror::Mirrors::for_realm(
        &realm.name,
        &realm.sources,
        &varve_core::host_platform(),
    )?;
    let cached = varve_core::IndexCache::at_root(ctx.store.root()).load(&line)?;
    let trust = realm_trust(realm)?;
    let policy = varve_core::IndexPolicy {
        realm: &realm.name,
        trust: &trust,
        required: realm.signed_index,
    };
    // The same `check` the install path runs, so the two cannot disagree about
    // what a valid index is. It verifies against the realm root, refuses a
    // counter regression, and reports a layer the source declines to serve.
    //
    // Per source, fetch AND check: an index a mirror serves that the realm's
    // root did not sign is refused and the next source is asked
    // (REQ-MIRROR-002 clause 2).
    //
    // What one source proves is a baseline for the next even if that source's
    // answer then fails (varve#311): `proven` holds the highest index any
    // source verified in this run, and a later source is judged against the
    // higher of that and the cache. Memory only: `outdated` writes nothing.
    let proven: std::cell::RefCell<Option<varve_core::LineIndex>> = std::cell::RefCell::new(None);
    let verified = sources
        .attempt_some(
            |source, is_primary| -> Result<_, varve_core::InstallError> {
                // With no cached index this machine has nothing to bound a
                // mirror's answer by: "nothing newer" from a mirror could be
                // an old index, and is not an answer.
                if !is_primary && cached.is_none() {
                    return Err(varve_core::InstallError::IndexFirstContactNeedsPrimary {
                        line: line.clone(),
                    });
                }
                let envelope = source.fetch_line_index(&line)?;
                if let Some(doc) = envelope
                    .as_deref()
                    .and_then(|b| varve_core::lineindex::proven_by(&line, b, &trust))
                {
                    let held = proven.borrow_mut().take();
                    *proven.borrow_mut() = varve_core::lineindex::higher_counter(held, Some(doc));
                }
                let served = source.served_layers(&line)?;
                let baseline =
                    varve_core::lineindex::higher_counter(cached.clone(), proven.borrow().clone());
                Ok(varve_core::lineindex::check(
                    &line,
                    envelope.as_deref(),
                    served.as_deref(),
                    baseline.as_ref(),
                    &policy,
                )?)
            },
            varve_core::InstallError::fails_over,
        )
        .map_err(|failures| {
            // `attempt_some` errors when a source failed to answer, including
            // when others answered "none": absence is then UNKNOWN, and is
            // said so rather than reported as "publishes no index".
            sources_failed(&realm.name, failures).context(format!(
                "whether realm '{}' has a newer layer for line {line} could not be established",
                realm.name
            ))
        })?;

    let Some(index) = verified else {
        let msg = format!(
            "realm '{}' publishes no signed line index for {line}, so whether a newer layer \
             exists cannot be established. A tag listing would answer, and is refused: a \
             registry that hides a layer is undetectable that way (see `varve docs \
             attach-index`)",
            realm.name
        );
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                "command": "outdated",
                "realm": realm.name,
                "line": line,
                "pinned": pinned.to_string(),
                "answerable": false,
                "reason": "no-signed-index",
                "detail": msg,
                }))
                .expect("report serialises")
            );
        } else {
            println!("cannot answer: {msg}");
        }
        return Ok(());
    };

    let (newer, unparseable) = index.newer_than(pinned);

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
            "command": "outdated",
            "realm": realm.name,
            "line": line,
            "pinned": pinned.to_string(),
            "answerable": true,
            "index_counter": index.counter,
            "pin_listed": pin_listed(pinned, &index),
            "newer": newer.iter().map(|l| serde_json::json!({
                "layer": l.layer,
                "digest": l.digest,
                "channel": l.channel,
            })).collect::<Vec<_>>(),
            "unparseable": unparseable,
            }))
            .expect("report serialises")
        );
    } else if newer.is_empty() {
        println!("{}", nothing_newer(pinned, &realm.name, &line, &index));
    } else {
        println!(
            "{} newer layer(s) for line {line}, signed by realm '{}' (index #{}):",
            newer.len(),
            realm.name,
            index.counter
        );
        for l in &newer {
            println!("  {} {} {}", l.layer, l.channel, l.digest);
        }
        // The REAL invocation, with the layers in hand — `varve diff` takes two
        // positional arguments and has no `--to`. A hint that does not run is
        // worse than none: the reader types it, gets "unexpected argument", and
        // stops trusting the rest of the output.
        if let Some(newest) = newer.last() {
            println!(
                "\n`varve diff {pinned} {}` shows what changing would change.",
                newest.layer
            );
        }
        println!("Nothing here changed the pin or the store.");
    }
    for u in &unparseable {
        eprintln!("note: the index names {u:?}, which this varve cannot order");
    }
    Ok(())
}

/// Fetch, transitively, every layer `start` composes that is not installed
/// (REQ-COMPOSEINSTALL-001), each from the realm its include names. Returns
/// the layers that could not be fetched, each with its own reason.
///
/// One walk for the pinned layer and for an override's source layer: an
/// override layer that composes others is installed with them, as `seed` and
/// `verify` expect (REQ-OVERRIDE-001). `seen` and `composed_count` span both.
#[allow(clippy::too_many_arguments)]
fn follow_includes_from(
    ctx: &ProjectCtx,
    start: Vec<varve_core::store::InstalledLayer>,
    follow_includes: bool,
    platform: &str,
    now: &str,
    pinned_origin: Option<&str>,
    seen: &mut std::collections::BTreeSet<String>,
    composed_count: &mut usize,
) -> anyhow::Result<Vec<String>> {
    let mut missing: Vec<String> = Vec::new();
    let mut queue: Vec<varve_core::store::InstalledLayer> = start;
    // A work bound, and named as one: the cycle and depth limits live in
    // the walker. This only stops a pathological graph from spinning here.
    let mut visits = 0usize;
    while let Some(current) = queue.pop() {
        visits += 1;
        if visits > varve_core::compose::MAX_DEPTH * 64 {
            bail!(
                "composition graph has more than {} nodes to visit — refusing to walk \
                 further; this is a mistake, not a design",
                varve_core::compose::MAX_DEPTH * 64
            );
        }
        let Ok(bytes) = std::fs::read(current.root.join("layer.json")) else {
            continue;
        };
        let Ok(view) = varve_core::compose::view(&bytes) else {
            continue;
        };
        for inc in &view.includes {
            if !seen.insert(inc.digest.clone()) {
                continue;
            }
            *composed_count += 1;
            if let Some((_, found)) = ctx.store.find_anywhere(&inc.digest)? {
                queue.push(found);
                continue;
            }
            // Not installed. Fetch it from the realm the include NAMES —
            // that realm's registry, verified against that realm's root,
            // laid down in that realm's partition. Never ours: the include
            // naming a realm is the whole trust boundary.
            let name = inc.layer.clone().unwrap_or_else(|| inc.digest.clone());
            let realm_name = match (&inc.realm, follow_includes) {
                (Some(r), true) => r.clone(),
                _ => {
                    missing.push(match &inc.realm {
                        Some(r) => format!(
                            "{name} (realm '{r}'): not fetched — --no-follow-includes was given"
                        ),
                        None => format!(
                            "{name}: not fetched — the include names no realm, so there is \
                             no registry to fetch it from and no root that vouches for it"
                        ),
                    });
                    continue;
                }
            };
            match fetch_included_layer(
                ctx,
                &inc.digest,
                inc.layer.as_deref(),
                &realm_name,
                platform,
                now,
                pinned_origin,
            ) {
                Ok(entry) => {
                    println!(
                        "  fetched composed layer {} from realm '{realm_name}'",
                        entry.layer
                    );
                    queue.push(entry);
                }
                Err(e) => missing.push(format!("{name} (realm '{realm_name}'): {e:#}")),
            }
        }
    }
    Ok(missing)
}

fn install(
    store: &Store,
    from: Option<&str>,
    platform: Option<String>,
    follow_includes: bool,
) -> anyhow::Result<()> {
    let platform = platform.unwrap_or_else(varve_core::host_platform);
    let ctx = project_ctx(store)?;
    // The sources: an explicit `--from` is one source the operator chose, which
    // overrides the realm's list; otherwise the realm's own, primary first and
    // then its mirrors in the order written (REQ-MIRROR-002 clause 1).
    let sources = match (from, &ctx.realm) {
        (Some(explicit), _) => varve_core::mirror::Mirrors::single(explicit, &platform)?,
        (None, Some(realm)) => {
            varve_core::mirror::Mirrors::for_realm(&realm.name, &realm.sources, &platform)?
        }
        (None, None) => {
            bail!("no source: pass --from, or name a realm in the pin so its registry applies")
        }
    };
    // The registry the user named as THEIR target: the explicit `--from`, else
    // the pinned realm's primary. Included realms get the environment
    // credential only on this origin (varve#312).
    let pinned_origin: Option<String> = match (from, &ctx.realm) {
        (Some(explicit), _) => varve_core::mirror::spec_origin(explicit),
        (None, Some(realm)) => varve_core::mirror::primary_origin(&realm.sources),
        (None, None) => None,
    };
    let pin = &ctx.pin;
    let verifier = ctx_verifier(&ctx)?;
    let store = &ctx.store;
    let mut marks = varve_core::HighWaterMarks::load(store.root())?;
    let now = today_rfc3339();
    // The realm's line-index obligation (REQ-INDEXAUTH-001). The realm is
    // where every other trust question is settled, so it is where this one is
    // read: its name for the error, its trust root as the ONLY key an index
    // may verify against, and its `signed-index` declaration deciding whether
    // absence is fatal (clause 5). A realmless pin gets `None` — there is then
    // no root that could have signed an index, so there is nothing to check
    // and nothing that could be hidden from a check that cannot exist.
    let realm_trust_here = ctx.realm.as_ref().map(realm_trust).transpose()?;
    let index = ctx
        .realm
        .as_ref()
        .zip(realm_trust_here.as_ref())
        .map(|(realm, trust)| varve_core::IndexPolicy {
            realm: &realm.name,
            trust,
            required: realm.signed_index,
        });
    let policy = varve_core::InstallPolicy {
        index,
        now: &now,
        staleness_threshold_days: 90,
        platform: &platform,
    };
    // Fetch AND verify against each source in turn: bytes that fail the realm's
    // root are refused and the next source is asked, never accepted on a
    // mirror's say-so (REQ-MIRROR-002 clause 2). With one source this is the
    // plain install and its error is returned unchanged.
    let prior_mark = marks.mark(pin.layer.line());
    let installed = sources.attempt(
        |source, is_primary| {
            varve_core::install_from(
                pin, source, &verifier, store, &mut marks, &policy, is_primary,
            )
        },
        varve_core::InstallError::fails_over,
    );
    let outcome = match installed {
        Ok(outcome) => outcome,
        Err(failures) => {
            let realm = ctx.realm.as_ref().map_or("-", |r| r.name.as_str());
            // The source that produced the failing verdict (the last one
            // asked), not whichever answers a fresh fetch: the diagnosis must
            // be about the bytes that failed.
            let failing_source = failures.last().map(|(label, _)| label.clone());
            let e: anyhow::Error = sources_failed(realm, failures);
            // REQ-ROTATE-002 clause 3. "No valid signatures" is
            // indistinguishable from a forgery by a stranger, and the one
            // thing the consumer cannot deduce is which they are looking at.
            // If the realm declares the root that DID sign these bytes as one
            // it retired, say so. Re-fetching the manifest here is cheap
            // because we are already failing, and it keeps the diagnostic out
            // of the success path entirely.
            //
            // This does not, and must not, change the verdict: `e` is still
            // returned. A retired root explains a rejection; it never lifts
            // one.
            if let Some(realm) = ctx.realm.as_ref()
                && !realm.retired_roots.is_empty()
                && let Some(failing) = failing_source
                    .as_deref()
                    .and_then(|label| sources.source_for_label(label))
                && let Ok(bytes) =
                    failing.fetch_manifest(&varve_core::source::LayerRef::Name(pin.layer.clone()))
                && let Some(why) =
                    realm.explain_retired_signature(&bytes, varve_core::verify::LAYER_PAYLOAD_TYPE)
            {
                return Err(e.context(why));
            }
            return Err(e);
        }
    };
    note_mirror_acceptance(
        &sources,
        pin.layer.line(),
        &match prior_mark {
            Some(mark) => format!("high-water mark #{mark}"),
            None => status_bound(
                marks.carried_status(&pin.layer.line().to_string()),
                realm_trust_here.as_ref().and_then(|trust| {
                    varve_core::StatusCache::at_root(store.root())
                        .load(pin.layer.line(), trust)
                        .ok()
                        .flatten()
                }),
            ),
        },
        outcome.omission_check_skipped,
    );
    // Clause 4: REPORT what the realm asserts the line contains, beside what
    // this install accepted. Reported and NOT enforced, deliberately — raising
    // the anti-rollback mark to the newest counter that merely EXISTS would
    // make a deliberately-pinned older layer uninstallable the moment the realm
    // publishes a newer one, which breaks frozen toolchains to defend against
    // an attack varve does not have (a consumer naming an exact layer cannot be
    // tricked by a withheld newer one). What they CANNOT do is see it — so it
    // is said out loud here.
    if let Some(high_water) = outcome.index_high_water {
        let realm = ctx.realm.as_ref().map(|r| r.name.as_str()).unwrap_or("-");
        println!(
            "  realm '{realm}' signed index for line {}: greatest counter {high_water}; this \
             install accepted counter {} (reported, not enforced — your pin stays installable)",
            pin.layer.line(),
            outcome.counter
        );
    }
    if let Some(age) = outcome.staleness_days {
        eprintln!(
            "warning: layer {} was issued {age} days ago — check whether a newer deposit of \
             its line exists",
            outcome.layer
        );
    }
    // A tool the layer builds for other platforms only, named now rather than
    // discovered as a refusal at first use (REQ-PLATFORM-001).
    for tool in &outcome.platform_gaps {
        eprintln!(
            "note: layer {} has no {} build of {tool}; it will not be available here",
            outcome.layer, outcome.platform
        );
    }
    // Carriage, reported at the moment the evidence crosses the boundary
    // (REQ-ATTEST-002). `varve verify` is what says whether each still binds;
    // this only says what travelled, so a consumer downstream of a mirror can
    // see a drop instead of inferring it from silence.
    if outcome.attestations_carried > 0 {
        println!(
            "  carried {} attestation(s) with the layer — `varve verify` reports what each \
             claims and whether it still binds",
            outcome.attestations_carried
        );
    }
    if let Some(note) = &outcome.attestation_note {
        eprintln!(
            "warning: layer {} carried attestations that did not survive the trip: {note}",
            outcome.layer
        );
    }

    // A composed layer is only usable once EVERYTHING it composes is installed
    // — transitively (REQ-NOSILENT-001 clause 4). install exited 0 on a
    // composition `verify` rejects, so `run` then executed a tool from an
    // unverified included layer, and the error the user eventually hit named
    // `varve install`, which cannot take a layer or a digest, so following it
    // was a no-op loop.
    //
    // The check used to look only at the root's OWN includes, so a chain
    // root -> mid -> leaf with `leaf` missing passed: root's direct includes
    // were all present. `verify` walks the whole graph and rejects it at depth
    // 2, while `docs verify` promises "the CI gate and the install agree".
    // They now reach the same verdict.
    // THE COMPOSITION IS A DAG, and is walked as one. A digest reached twice by
    // different paths is a DIAMOND — two layers sharing a base, the ordinary
    // case — and is visited once; a digest reached again on its OWN path is a
    // cycle and is refused by the walker in varve-core. A composition that
    // includes another composition is just a longer path: the scan below
    // re-queues every layer it finds, so a chain root -> mid -> leaf reports a
    // missing leaf rather than passing because the root's direct includes were
    // all present (REQ-NOSILENT-001 clause 4).
    //
    // Missing layers are FETCHED, not merely named (REQ-COMPOSEINSTALL-001).
    // An include carries a digest fixed at signing, so a fetch cannot
    // substitute anything: what arrives hashes to that digest or is refused.
    // Declining to fetch bought no safety and cost a pinned directory per
    // layer. What is still refused: an include whose realm this project does
    // not define, or whose registry cannot be reached — "I could not fetch it"
    // must never look like "it is not needed".
    let mut composed_count = 0usize;
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if let Some(entry) = ctx.store.get(&outcome.digest)? {
        // One list, each entry carrying its OWN reason. A layer we tried to
        // fetch and could not (credentials, network, a digest the registry
        // does not hold) and one we never attempted (`--no-follow-includes`,
        // or an include naming no realm — with no realm there is no registry
        // and no root, so there is nothing to fetch it FROM) send an operator
        // to different places, and a single blended paragraph of advice names
        // credentials at someone whose realm is simply undefined.
        let missing = follow_includes_from(
            &ctx,
            vec![entry],
            follow_includes,
            &platform,
            &now,
            pinned_origin.as_deref(),
            &mut seen,
            &mut composed_count,
        )?;
        if !missing.is_empty() {
            // Clause 3: REFUSE BEFORE claiming success. This used to print
            // "installed layer X" and THEN error, leaving a layer in
            // `varve list` that no other command would touch.
            //
            // The remedy named here has to match what install actually does.
            // It fetches now, so the old "install each first — a composed
            // layer does not fetch it" would send an operator whose registry
            // needs a `docker login` to build a second pinned directory that
            // fails in exactly the same way. Each entry carries the reason it
            // failed; the advice below is about what to DO with that reason.
            bail!(
                "layer {} composes {} layer(s) that are not installed:\n  {}\n\
                 Each included layer is fetched from the registry ITS OWN realm names and \
                 verified against that realm's trust root. If the reason above is a credential \
                 or network failure, it is per REGISTRY, not per layer: `docker login <host>` \
                 (or `podman login`) once per host, or set $VARVE_REGISTRY_AUTH. If it cannot \
                 be fetched here at all — an air gap, an archive, a realm this machine cannot \
                 see — install it by hand: give it its own pin (a directory whose varve.toml \
                 names that realm, channel and layer), run `varve install` there, then re-run \
                 this one; both land in the same store. To install exactly the pinned layer and \
                 nothing else, pass --no-follow-includes. The list is TRANSITIVE — a layer \
                 named here may be one this layer composes only indirectly. \
                 See `varve docs composition`.",
                outcome.layer,
                missing.len(),
                missing.join("\n  ")
            );
        }
    }
    // Overrides (REQ-OVERRIDE-001 clause 1, DD-043 (2)): each source layer is
    // fetched THROUGH THE SAME PIPELINE an `[[include]]` uses —
    // `install_by_digest_checked`, from this pin's own sources, verified
    // against this pin's realm root, its line index and high-water mark
    // checked, payloads laid down content-addressed in this pin's partition.
    // There is no other way in: a digest no source serves, or bytes that fail
    // the root, refuse the install (clause 2).
    //
    // Refusals happen as early as they can be decided (the review's M4):
    //   1. clause 4 needs only the pin and the pinned layer — asked before any
    //      override layer is fetched;
    //   2. another layer under the digest, another channel, no such tool for
    //      this platform — asked of the VERIFIED manifest, before payloads are
    //      laid down or the line's high-water mark moves;
    //   3. anything else `resolve` decides is asked once all is installed.
    // Clause 4 from what the pinned layer CARRIES, not from what resolves
    // on this host: `install --platform <other>` must not be refused because
    // this machine has no build of a pinned tool.
    if !pin.overrides.is_empty() {
        // "Could not tell" refuses: with the pinned layer's store entry gone,
        // nothing says what the pin has, and an override must not pass on it.
        let Some(pinned) = store.get(&outcome.digest)? else {
            bail!(
                "layer {} ({}) is not in the store it was just installed into, so what it \
                 carries cannot be told — refusing every override rather than guessing",
                outcome.layer,
                outcome.digest
            );
        };
        varve_core::overrides_carried_by_pin(pin, &pinned, store, &platform)?;
    }
    let mut override_entries: Vec<varve_core::store::InstalledLayer> = Vec::new();
    for o in &pin.overrides {
        // Already here FOR THIS PLATFORM: nothing to fetch. One laid down for
        // another platform is fetched again for this one — the refusal that
        // sends a user here must name a fix that works.
        if let Some(have) = store.get(&o.digest)?
            && have.platform.as_deref().is_none_or(|p| p == platform)
        {
            // Installed already — by an earlier install, or by pinning it
            // directly — and still held to the same manifest checks: on
            // another platform nothing after this would check it.
            let bytes = std::fs::read(have.root.join("layer.json"))
                .with_context(|| format!("cannot read layer {}'s manifest", have.layer))?;
            let manifest = varve_core::LayerManifest::parse(&bytes)?;
            varve_core::overrides::check_manifest(
                &o.tool,
                &o.layer,
                pin.channel,
                &platform,
                &manifest,
            )
            .map_err(|why| {
                anyhow::anyhow!(
                    "override {}: layer {} ({}) is refused: {why}",
                    o.tool,
                    o.layer,
                    o.digest
                )
            })?;
            // …and to the line's mark, as a fetch would be: being installed
            // already is not consent to go below it (DD-043 (2)). The mark
            // may have moved past the layer since it was laid down; `verify`
            // refuses that, so `install` must not accept it.
            if let varve_core::RollbackVerdict::Rollback {
                line,
                presented,
                high_water,
            } = marks.check(&manifest)
            {
                bail!(
                    "override {}: layer {} presents counter {presented} while the {line} line's \
                     high-water mark is {high_water} — a validly-signed older layer is what \
                     anti-rollback exists to refuse, and it is refused though it is installed \
                     already",
                    o.tool,
                    have.layer
                );
            }
            override_entries.push(have);
            continue;
        }
        let expected_line = o.layer.line().clone();
        let check = |m: &varve_core::LayerManifest| {
            varve_core::overrides::check_manifest(&o.tool, &o.layer, pin.channel, &platform, m)
        };
        let fetched = sources
            .attempt(
                |source, is_primary| {
                    varve_core::install_by_digest_checked(
                        &o.digest,
                        source,
                        &verifier,
                        store,
                        &mut marks,
                        &policy,
                        if is_primary {
                            varve_core::DigestRole::Primary
                        } else {
                            varve_core::DigestRole::Mirror {
                                expected_line: Ok(&expected_line),
                            }
                        },
                        &check,
                    )
                },
                varve_core::InstallError::fails_over,
            )
            .map_err(|failures| {
                let realm = ctx.realm.as_ref().map_or("-", |r| r.name.as_str());
                sources_failed(realm, failures).context(format!(
                    "override {}: layer {} ({}) could not be installed from this pin's realm — \
                     nothing else is tried; the override is refused",
                    o.tool, o.layer, o.digest
                ))
            })?;
        println!(
            "  override {}: installed layer {} (counter {}) {}",
            o.tool, fetched.layer, fetched.counter, fetched.digest
        );
        // Just installed into this store, so it must be there; if it is not,
        // its includes cannot be followed — "could not tell" refuses.
        let Some(entry) = store.get(&fetched.digest)? else {
            bail!(
                "override {}: layer {} ({}) is not in the store it was just installed into, so \
                 what it composes cannot be followed — refusing",
                o.tool,
                fetched.layer,
                fetched.digest
            );
        };
        override_entries.push(entry);
    }
    // What an override layer composes is installed with it, by the same walk
    // the pinned layer's includes take, so `seed` (which carries an override
    // layer's includes) finds them here. Dispatch takes only the tool from the
    // override layer's own `bin/`, and `verify` checks that layer itself.
    // Counted apart from the pin's: they are not what the pinned layer
    // composes.
    let mut override_composed = 0usize;
    if !override_entries.is_empty() {
        let missing = follow_includes_from(
            &ctx,
            override_entries,
            follow_includes,
            &platform,
            &now,
            pinned_origin.as_deref(),
            &mut seen,
            &mut override_composed,
        )?;
        if !missing.is_empty() {
            bail!(
                "an override layer composes {} layer(s) that are not installed:\n  {}\n\
                 They are fetched from the registry each include's realm names, exactly as the \
                 pinned layer's are; see `varve docs composition`.",
                missing.len(),
                missing.join("\n  ")
            );
        }
    }
    // Every other override refusal (DD-043 (3)) is decided by `resolve`;
    // asking it here makes `install` refuse what every later dispatch would.
    // Only for THIS machine: `resolve` refuses an override layer installed
    // for another platform, which is exactly what `install --platform <other>`
    // lays down; the check then runs where the toolchain is dispatched.
    if !pin.overrides.is_empty() && platform == varve_core::host_platform() {
        let resolved = varve_core::resolve(pin, store)?;
        println!(
            "  toolchain is MIXED: {} from other layers of the realm (VARVE_OVERRIDES={})",
            resolved
                .overrides
                .iter()
                .map(|o| o.tool.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            varve_core::overrides::env_value(&resolved.recorded_overrides())
        );
    }
    // Auto-cache a baseline line-status the source carries beside the layer
    // (DD-008, REQ-STATUS-DIST-001), so `varve status` works with zero extra
    // steps after any install — a local oci-layout OR a registry (oci://)
    // pull (varve#34). Verified against the same realm/trust root; a bad,
    // stale, or unfetchable one is a note, never fatal to an otherwise-good
    // install. The consumer still owns freshness via `varve status --from-file`.
    let line = pin.layer.line().clone();
    let layer_ref = match &pin.digest {
        Some(digest) => varve_core::LayerRef::Digest(digest.clone()),
        None => varve_core::LayerRef::Name(pin.layer.clone()),
    };
    let trust = ctx_trust(&ctx)?;
    // ONLY the realm's PRIMARY may supply the status that is cached
    // (REQ-MIRROR-002). The cache is what a later digest-pinned install reads
    // as rollback CONSENT, so a status taken from a mirror (which may lag a
    // yank) would launder the mirror's word into a consent it could not give
    // directly. A mirror is asked for nothing here; if the primary could not
    // be reached, no baseline is cached and that is said.
    //
    // Only a failure of THAT source's document is a note. A verified verdict
    // (a counter regression against the cache) or a local error stops here.
    match sources.attempt_some(
        |source, is_primary| {
            if !is_primary {
                return Ok(None);
            }
            varve_core::cache_baseline_line_status(source, &layer_ref, &line, &trust, store.root())
        },
        varve_core::LineStatusError::fails_over,
    ) {
        Ok(Some(counter)) => {
            println!("cached baseline line-status #{counter} for line {line}");
        }
        Ok(None) => {}
        Err(failures) => {
            let why = failures
                .iter()
                .map(|(label, e)| format!("{label}: {e}"))
                .collect::<Vec<_>>()
                .join("; ");
            eprintln!(
                "note: no baseline line-status was cached: only the realm's primary may \
                 supply one (a mirror's could grant rollback consent it cannot give), and \
                 it could not: {why}"
            );
        }
    }
    // The verdict `verify` will give on the marks, asked before success is
    // claimed: a layer fetched later in this install, or another install, may
    // have moved a line past one accepted earlier (REQ-INSTALLVERIFY-001).
    // After the line-status is cached, because consent is read from it.
    let installed = |digest: &str| -> anyhow::Result<varve_core::InstalledLayer> {
        store
            .get(digest)?
            .with_context(|| format!("layer {digest} is not in the store it was installed into"))
    };
    let pinned = installed(&outcome.digest)?;
    let overriding = pin
        .overrides
        .iter()
        .map(|o| Ok((o.tool.as_str(), installed(&o.digest)?)))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let below = refuse_below_marks(&ctx, store, &pinned, &overriding)?;
    println!(
        "installed layer {} (counter {}) {}",
        outcome.layer, outcome.counter, outcome.digest
    );
    // REQ-ROLLBACK-002: going past the machine's mark is a decision, and a
    // decision that is not said out loud is indistinguishable from a bug.
    // `below` is the same decision when this install's own override moved the
    // mark after the pinned layer was laid down.
    if let Some(note) = outcome.digest_consent.as_ref().map(|c| c.note()).or(below) {
        println!("{note}");
    }
    if composed_count > 0 {
        println!(
            "  composes {composed_count} installed layer(s), transitively — `varve verify` \
             checks each against its own realm's trust root"
        );
    }
    if override_composed > 0 {
        println!(
            "  the override layer(s) compose {override_composed} further installed layer(s), \
             transitively — fetched from the realm each include names"
        );
    }
    Ok(())
}

fn verify(
    store: &Store,
    all: bool,
    exports: &[PathBuf],
    lockfile: Option<&std::path::Path>,
    timing: bool,
) -> anyhow::Result<()> {
    note_live_tree();
    let ctx = project_ctx(store)?;
    let verifier = ctx_verifier(&ctx)?;
    let store = &ctx.store;
    // Record, never fail (REQ-PASSTHROUGH-001 clause 4): a session that lets a
    // shim run PATH binaries can still verify the layer, but a CI log that
    // shows "verified" should also show that this was not a pure session.
    let ambient = ambient_policy();
    if !ambient.is_empty() {
        println!(
            "ambient tools allowed in this session: {} (user configuration; a shim may run a \
             binary from PATH outside the layer — the layer is verified, those binaries are not)",
            varve_core::shimfallback::describe_allow(&ambient)
        );
    }
    if all {
        // REQ-VERIFYALL-001: EVERY partition, each layer against ITS OWN
        // realm's root. `--help` has always promised "every installed layer";
        // this used to list only the pinned realm's partition, so a tampered
        // layer in another realm passed with exit 0 (varve#84). The realm
        // boundary is preserved in WHICH KEY verifies WHAT, not in what gets
        // looked at.
        verify_every_partition(&ctx, timing)?;
        // `--all` verified every installed layer, override layers included;
        // the project's own toolchain is still named for what it is.
        if !ctx.pin.overrides.is_empty() {
            let recorded: Vec<varve_core::overrides::RecordedOverride> = ctx
                .pin
                .overrides
                .iter()
                .map(|o| varve_core::overrides::RecordedOverride {
                    tool: o.tool.clone(),
                    layer: o.layer.to_string(),
                    digest: o.digest.clone(),
                })
                .collect();
            println!(
                "MIXED: this project's toolchain is {} — layer {} with {}",
                varve_core::overrides::identity(&ctx.pin.layer.to_string(), &recorded),
                ctx.pin.layer,
                varve_core::overrides::env_value(&recorded)
            );
        }
        return Ok(());
    }
    let resolved = varve_core::resolve(&ctx.pin, store)?;
    for o in &resolved.overrides {
        // DD-043 (5): the override's source layer is verified like the pinned
        // one — its signature against this realm's root, every payload against
        // its signed digest. Reported BEFORE the pinned layer's verdict so no
        // "verified" line for the pin can be read without the mix above it.
        let (checked, spent) = varve_core::verify_installed_timed(
            store,
            &o.layer,
            &verifier,
            &o.layer.verify_platform(),
        )
        .with_context(|| {
            format!(
                "override {}: layer {} {} does not verify",
                o.tool, o.layer.layer, o.layer.digest
            )
        })?;
        if timing {
            report_timing(&o.layer.layer.to_string(), &spent);
        }
        println!(
            "override {}: layer {} {} verified: signature OK, {checked} tool(s) match their \
             signed digests",
            o.tool, o.layer.layer, o.layer.digest
        );
    }
    let layers = vec![resolved.layer.clone()];
    for layer in layers {
        let (checked, spent) =
            varve_core::verify_installed_timed(store, &layer, &verifier, &layer.verify_platform())?;
        if timing {
            report_timing(&layer.layer.to_string(), &spent);
        }
        println!(
            "layer {} {} verified: signature OK, {checked} tool(s) match their signed digests",
            layer.layer, layer.digest
        );
        report_attestations(&ctx, &layer, &resolved.recorded_overrides())?;
        // A composition is only as trustworthy as every layer in it. Verifying
        // the root alone left an UNSIGNED included layer dispatching while
        // verify reported OK (found by clean-room review) — the included
        // layer's tools are on PATH exactly like the root's.
        verify_composition(&ctx, store, &layer)?;
    }
    // DECLARED exports first, and without being told (REQ-EXPORTDECL-001
    // clause 3). `--export DIR` below stays for a directory nobody has declared
    // yet; a declared one is checked whether or not anyone remembers it, which
    // is the whole difference between a gate and a habit.
    verify_declared_exports(&ctx, store)?;
    if !exports.is_empty() {
        verify_exports(
            &resolved.layer.digest,
            &resolved.recorded_overrides(),
            exports,
        )?;
    }
    if let Some(path) = lockfile {
        verify_lockfile(&ctx, path)?;
    }
    // A verified layer that PATH does not actually reach is the gap between
    // what is signed and what executes — the one varve exists to close. verify
    // is where environment drift belongs (the precedent REQ-EXPORT-SYNC-001
    // set for stale exports), so this fails rather than warns (varve#66).
    verify_no_shadowing(&ctx, store)?;
    // varve#76: verify claimed to be "the install-time verdict, repeated
    // offline" and was not — the install-time verdict includes anti-rollback
    // and verify's did not, so a pin downgraded to an already-installed older
    // layer verified clean, exit 0. The docs tell people to run verify in CI
    // AS THE GATE, so the downgrade passed the gate. Per-line offline
    // anti-rollback is varve's most defensible property; the command a
    // consumer runs to check it must check it.
    verify_no_rollback(&ctx, store)?;
    if resolved.is_mixed() {
        // The last line a CI log shows: the verdict is for a MIXED toolchain,
        // never for the pinned layer alone (REQ-OVERRIDE-001 clause 3).
        println!(
            "MIXED: verified toolchain {} — layer {} with {} (every override layer verified \
             above)",
            varve_core::overrides::identity(
                &resolved.layer.layer.to_string(),
                &resolved.recorded_overrides()
            ),
            resolved.layer.layer,
            varve_core::overrides::env_value(&resolved.recorded_overrides())
        );
    }
    Ok(())
}

/// Where verify spent its time, on STDERR (REQ-VERIFYSTREAM-001 clause 2).
///
/// stderr, not stdout: a verdict is what a caller parses, and clause 3 forbids
/// making verify's machine-readable output depend on whether someone asked for
/// a measurement.
///
/// Reported as rates as well as totals, because "read took 0.9 s" is not
/// actionable while "read ran at 2.2 GiB/s" says at once whether the disk is
/// the wall. There is no decompress line: verify hashes each payload exactly as
/// signed, so there is nothing to decompress, and printing a zero would suggest
/// a stage that had been measured and found free.
fn report_timing(layer: &str, t: &varve_core::VerifyTiming) {
    let rate = |bytes: u64, d: std::time::Duration| {
        let secs = d.as_secs_f64();
        if secs <= 0.0 || bytes == 0 {
            return "-".to_string();
        }
        format!(
            "{:.2} GiB/s",
            bytes as f64 / secs / (1024.0 * 1024.0 * 1024.0)
        )
    };
    let mib = t.payloads.bytes as f64 / (1024.0 * 1024.0);
    eprintln!(
        "timing {layer}: {} payload(s), {mib:.1} MiB — read {:.3} s ({}), hash {:.3} s ({}), \
         signature {:.3} s, manifest {:.3} s; verify does not decompress",
        t.checked,
        t.payloads.read.as_secs_f64(),
        rate(t.payloads.bytes, t.payloads.read),
        t.payloads.hash.as_secs_f64(),
        rate(t.payloads.bytes, t.payloads.hash),
        t.signature.as_secs_f64(),
        t.manifest.as_secs_f64(),
    );
}

/// `varve verify --all` (REQ-VERIFYALL-001): walk EVERY partition in the store.
///
/// Three properties this must have, each of which the old version lacked:
///   * every realm partition is walked, not only the pinned project's;
///   * each layer is checked against the root of the realm that OWNS its
///     partition — using the pinned project's root for another realm's layer
///     would be trust widening, the precise thing realms exist to prevent;
///   * every failure is reported, with layer id AND path, and the scope
///     actually covered is printed. It was fail-fast and in one observed run
///     the only layer id on screen belonged to a different, healthy layer.
fn verify_every_partition(ctx: &ProjectCtx, timing: bool) -> anyhow::Result<()> {
    let cwd = std::env::current_dir().context("cannot determine working directory")?;
    // fingerprint -> (realm name, verifier). A partition whose realm is not
    // defined here cannot be checked, and is REPORTED rather than skipped: an
    // unverifiable layer sitting in the store is what this command is for.
    //
    // A realm that IS defined but whose trust cannot be built (a roles realm
    // whose delegation is missing or refused) is kept with the reason: telling
    // the operator the realm is "not defined" would send them to add what is
    // already there, and hide the delegation they need to repair.
    type Judge = Result<varve_core::PinnedKeyVerifier, String>;
    let mut by_fp: std::collections::BTreeMap<String, (String, Judge)> =
        std::collections::BTreeMap::new();
    for name in varve_core::realm::realm_names(&cwd).unwrap_or_default() {
        if let Ok(realm) = varve_core::resolve_realm(&cwd, &name) {
            let judge = realm
                .trust()
                .map(varve_core::PinnedKeyVerifier::from_trust)
                .map_err(|e| e.to_string());
            by_fp.insert(realm.fingerprint(), (name, judge));
        }
    }

    // The pin's own root, for the top-level (non-realm) partition.
    let own = ctx_verifier(ctx)?;
    let mut failures: Vec<String> = Vec::new();
    let mut checked_layers = 0usize;
    let mut total_layers = 0usize;
    let mut partitions_seen = 0usize;

    for (fp, part) in ctx.store.partitions() {
        let layers = part.list().unwrap_or_default();
        if layers.is_empty() {
            continue;
        }
        partitions_seen += 1;
        // Whose root speaks for this partition?
        let chosen = match &fp {
            Some(fp) => by_fp.get(fp).map(|(n, v)| (n.clone(), v.as_ref())),
            // The top-level core is not realm-scoped: the pin's own root.
            None => Some(("(no realm)".to_string(), Ok(&own))),
        };
        for layer in layers {
            total_layers += 1;
            if let Some((realm_name, Err(why))) = &chosen {
                failures.push(format!(
                    "layer {} ({}) sits in the partition of realm {realm_name}, which \
                     varve-realms.toml defines but whose trust cannot be built, so nothing \
                     can vouch for it: {why}\n    at {}",
                    layer.layer,
                    layer.digest,
                    layer.root.display()
                ));
                continue;
            }
            let Some((realm_name, Ok(verifier))) = &chosen else {
                failures.push(format!(
                    "layer {} ({}) sits in realm partition {} which varve-realms.toml does not \
                     define — nothing here can vouch for it. Add that realm, or remove the \
                     partition; an unverifiable layer in the store is exactly what `--all` is \
                     for.\n    at {}",
                    layer.layer,
                    layer.digest,
                    fp.clone().unwrap_or_default(),
                    layer.root.display()
                ));
                continue;
            };
            match varve_core::verify_installed_timed(
                &part,
                &layer,
                *verifier,
                &layer.verify_platform(),
            )
            .map(|(checked, spent)| {
                if timing {
                    report_timing(&layer.layer.to_string(), &spent);
                }
                checked
            }) {
                Ok(n) => {
                    checked_layers += 1;
                    println!(
                        "layer {} {} [realm {realm_name}] verified: signature OK, {n} tool(s) \
                         match their signed digests",
                        layer.layer, layer.digest
                    );
                }
                Err(e) => failures.push(format!(
                    "layer {} ({}) in realm {realm_name} FAILED: {e}\n    at {}",
                    layer.layer,
                    layer.digest,
                    layer.root.display()
                )),
            }
        }
    }

    if total_layers == 0 {
        bail!("nothing to verify — no layers installed");
    }
    // The scope, always — so a future regression that narrows what `--all`
    // covers shows up in the output instead of passing quietly.
    println!(
        "checked {checked_layers} of {total_layers} layer(s) across {partitions_seen} partition(s)"
    );
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("  {f}");
        }
        bail!(
            "{} of {} installed layer(s) did not verify — see `varve docs recovery`",
            failures.len(),
            total_layers
        );
    }
    Ok(())
}

/// Fail when the layer the PIN resolves to sits below its line's high-water
/// mark (varve#76).
///
/// Scoped to the resolved layer deliberately. An older layer merely PRESENT in
/// the store is not a danger — a consumer may keep one around — but the layer
/// the pin dispatches being stale is precisely the attack anti-rollback
/// exists to stop. Checking every installed layer would fail on legitimately
/// retained ones, and a check that fires on correct setups is one people
/// switch off (the REQ-SHADOW-001 lesson).
fn verify_no_rollback(ctx: &ProjectCtx, store: &Store) -> anyhow::Result<()> {
    let resolved = varve_core::resolve(&ctx.pin, store)?;
    let overriding: Vec<_> = resolved
        .overrides
        .iter()
        .map(|o| (o.tool.as_str(), o.layer.clone()))
        .collect();
    if let Some(note) = refuse_below_marks(ctx, store, &resolved.layer, &overriding)? {
        println!("{note}");
    }
    Ok(())
}

/// The refusal itself, for `verify` and for the end of `install`, so that the
/// two cannot differ (REQ-INSTALLVERIFY-001). Returns what to say when the pin's
/// digest consents to a layer below the mark.
fn refuse_below_marks(
    ctx: &ProjectCtx,
    store: &Store,
    pinned: &varve_core::InstalledLayer,
    overriding: &[(&str, varve_core::InstalledLayer)],
) -> anyhow::Result<Option<String>> {
    let mut note = None;
    let payload = std::fs::read(pinned.root.join("layer.json"))?;
    let manifest = varve_core::LayerManifest::parse(&payload)?;
    let marks = varve_core::HighWaterMarks::load(store.root())?;
    if let varve_core::RollbackVerdict::Rollback {
        line,
        presented,
        high_water,
    } = marks.check(&manifest)
    {
        // REQ-ROLLBACK-002: `install` accepted this layer on the strength of a
        // digest in the pin and a line-status that supports it; `verify` is
        // that verdict repeated offline and must reach the same answer from
        // the cached line-status, or the project could install and never pass
        // its own CI gate.
        let consent = match &ctx.pin.digest {
            Some(pinned) if *pinned == varve_core::manifest_digest(&payload) => {
                let trust = ctx_trust(ctx)?;
                match varve_core::cached_consent_why_not(
                    &manifest,
                    store.root(),
                    &trust,
                    &today_rfc3339(),
                ) {
                    None => Ok(()),
                    Some(why) => Err(format!(
                        "The pin names the layer by digest, which would be consent, but digest \
                         consent needs a verifiable line-status that reports the layer supported \
                         and not yanked, and {why}."
                    )),
                }
            }
            _ => Err(
                "The pin does not name the layer by digest, so there is no consent to \
                      go below the mark."
                    .to_string(),
            ),
        };
        if let Err(why) = consent {
            bail!(
                "the layer verifies, but the pin resolves to a STALE layer: {} presents counter \
                 {presented} while the {line} line's high-water mark is {high_water}. A \
                 validly-signed older layer is exactly what anti-rollback exists to refuse. \
                 {why} Move the pin forward, or if you are \
                 deliberately going back, see `varve docs recovery`.",
                manifest.layer
            );
        }
        note = Some(format!(
            "  note: {} is below this machine's anti-rollback mark ({presented} < {high_water} \
             on line {line}); accepted because the pin selects it by digest and the line's \
             cached, signed line-status reports it supported and not yanked.",
            manifest.layer
        ));
    }
    // An override's layer was installed the way an include is: its digest is
    // not consent to go below the mark (DD-043 (2)), so both refuse it.
    for (tool, layer) in overriding {
        let payload = std::fs::read(layer.root.join("layer.json"))?;
        let manifest = varve_core::LayerManifest::parse(&payload)?;
        if let varve_core::RollbackVerdict::Rollback {
            line,
            presented,
            high_water,
        } = marks.check(&manifest)
        {
            bail!(
                "override {tool}: layer {} presents counter {presented} while the {line} line's \
                 high-water mark is {high_water} — a validly-signed older layer is what \
                 anti-rollback exists to refuse",
                layer.layer
            );
        }
    }
    Ok(note)
}

/// Report the attestations a verified layer carries (REQ-ATTEST-002): what
/// each claims, who produced it, and whether it STILL binds to this layer and
/// these bytes under the trust root.
///
/// REPORTING, not refusal, and that is a decision rather than an omission. An
/// attestation that no longer binds is evidence about the evidence — the
/// consumer must see it — but a layer whose own signature and digests are good
/// is still a good layer. Failing `verify` on a third party's stale audit would
/// make varve's verdict depend on someone else's release cadence, in the one
/// tool whose purpose is frozen toolchains.
///
/// Called only AFTER `verify_installed` has re-checked the retained envelope:
/// the layer's name and digest are local labels until then, and joining an
/// attestation onto unverified labels is the defect clean-room review already
/// found in `check-attestation`.
fn report_attestations(
    ctx: &ProjectCtx,
    layer: &varve_core::InstalledLayer,
    current: &[varve_core::overrides::RecordedOverride],
) -> anyhow::Result<()> {
    let trust = ctx_trust(ctx)?;
    let reports = match varve_core::attestcarry::report_installed(
        &layer.root,
        &layer.layer.to_string(),
        &layer.digest,
        &trust,
    ) {
        Ok(reports) => reports,
        // A broken attestation store is surfaced, never fatal — same rule as
        // the binding verdict itself.
        Err(e) => {
            eprintln!("note: attestations carried by layer {} : {e}", layer.layer);
            return Ok(());
        }
    };
    if reports.is_empty() {
        return Ok(());
    }
    println!("  carries {} attestation(s):", reports.len());
    for r in &reports {
        // REQ-OVERRIDE-001: a statement signed under a MIXED toolchain says
        // which, and one that binds to this LAYER but was made under other
        // overrides than this project has does not describe this toolchain.
        let toolchain = varve_core::overrides::mismatch(&r.overrides, current);
        if r.binds
            && let Some(why) = &toolchain
        {
            println!(
                "    {kind} by {producer}: binds to this layer, but does NOT match this \
                 project's toolchain — {why}",
                kind = r.kind,
                producer = r.producer,
            );
        } else if r.binds {
            println!(
                "    {kind} by {producer}: binds to this layer (varve vouches for the \
                 association and the bytes' integrity — what {producer} CLAIMS is verified \
                 with {producer}'s own key)",
                kind = r.kind,
                producer = r.producer,
            );
        } else {
            println!(
                "    {kind} by {producer}: DOES NOT BIND — {reason}",
                kind = r.kind,
                producer = r.producer,
                reason = r.reason.as_deref().unwrap_or("unknown"),
            );
        }
        // The signer's session, as recorded in the signed statement. Printed
        // for a statement that verifies whether or not it still binds: the
        // record is about who signed it, not about this layer.
        if !r.overrides.is_empty() {
            println!(
                "      made under MIXED toolchain {}{}",
                varve_core::overrides::env_value(&r.overrides),
                if toolchain.is_none() {
                    " — matches this project's toolchain"
                } else {
                    ""
                }
            );
        }
        let ambient = ambient_sentence(&r.ambient_tools, "the signing session");
        if !ambient.is_empty() {
            println!("      {}", ambient.trim_start());
        }
    }
    Ok(())
}

/// Fail when PATH would run a different binary than the pin dispatches
/// (REQ-SHADOW-001 clause 3) — unless the project DECLARED that it would
/// (REQ-EXPORTDECL-001 clause 5).
///
/// A sourced SDK prepends its own bin to PATH, so its compiler shadows the
/// shims by construction. Whether that is a hijack or the entire point depends
/// on what the pin declared, and the declaration is why there are three
/// verdicts rather than two: `before-shims` is expected and must not fail —
/// a check that fires on the setup the project deliberately configured is one
/// people switch off, which is worse than not checking — while `after-shims`
/// means the declaration and the actual PATH disagree, a real fault with a
/// precise fix rather than the generic hijack report.
fn verify_no_shadowing(ctx: &ProjectCtx, store: &Store) -> anyhow::Result<()> {
    let resolved = varve_core::resolve(&ctx.pin, store)?;
    let path_var = std::env::var_os("PATH");
    // Our own binary: a shim is a symlink to VARVE, so reaching varve is the
    // supported route, not a conflict.
    let me = std::env::current_exe().ok();
    let mut shadowed = Vec::new();
    for (name, path) in &resolved.tools {
        if let varve_core::shadow::Shadowing::Shadowed { found } =
            varve_core::shadow::check(path_var.as_deref(), name, path, me.as_deref())
        {
            match varve_core::classify_shadowing(&ctx.pin, &ctx.root, &found) {
                varve_core::ShadowDeclaration::Expected(decl) => {
                    println!(
                        "note: {name} resolves to {} — inside the {} export declared \
                         `before-shims` in varve.toml, so this environment's own tool winning \
                         is what the project asked for, not a hijack",
                        found.display(),
                        decl.out
                    );
                }
                varve_core::ShadowDeclaration::ContradictsDeclaration(decl) => {
                    shadowed.push(format!(
                        "{name}: PATH resolves it to {}, inside the {} export at {} — but \
                         varve.toml declares that export `after-shims`, i.e. that varve's \
                         pinned tools win. The declaration and PATH disagree: either source \
                         {} BEFORE varve's env (so the shims land ahead of it — \
                         `varve env` emits exactly that order), or change the declaration to \
                         `path = \"before-shims\"` if this environment is meant to win.",
                        found.display(),
                        decl.kind,
                        decl.out,
                        decl.env
                            .as_ref()
                            .map(|e| e.script.clone())
                            .unwrap_or_default(),
                    ));
                }
                varve_core::ShadowDeclaration::Undeclared => {
                    shadowed.push(varve_core::shadow::describe(name, path, &found));
                }
            }
        }
    }
    if shadowed.is_empty() {
        return Ok(());
    }
    bail!(
        "the layer verifies, but {} of its tool(s) are not what your PATH runs \
         (REQ-SHADOW-001):\n\n{}",
        shadowed.len(),
        shadowed.join("\n\n")
    );
}

/// Check a project's lockfile against the pinned layer's `crate` entries
/// (REQ-LOCKPIN-001). Packages the layer does not pin are ignored — the layer
/// never claimed to cover every dependency.
fn verify_lockfile(ctx: &ProjectCtx, path: &std::path::Path) -> anyhow::Result<()> {
    let resolved = varve_core::resolve(&ctx.pin, &ctx.store)?;
    // READ THE LOCKFILE FIRST. An earlier version checked the layer's crates
    // before opening the file, so `--lockfile /does/not/exist` printed
    // "pins no crates — nothing to check" and exited 0 — naming a path it had
    // never opened. A gate that cannot fail is not a gate, and this one is sold
    // as the CI check for REQ-LOCKPIN-001.
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read lockfile {}", path.display()))?;
    let locked = varve_core::lockpin::parse_lockfile(&text, &path.display().to_string())?;

    // Only a layer that genuinely pins nothing may pass quietly, and it says
    // plainly that the check asserted nothing rather than implying agreement.
    // The composition, not just the root: a lockfile checked against one
    // layer of a composition silently asserts nothing about the crates the
    // INCLUDED layers pin, which is varve#79 wearing a different hat.
    let target = ExportTarget {
        store: ctx.store.clone(),
        entry: resolved.layer.clone(),
        verifier: ctx_verifier(ctx)?,
        realm: ctx_realm_name(ctx),
        // Overrides replace dispatched TOOLS only; the crates a lockfile is
        // checked against are the pinned composition's either way.
        overrides: resolved.recorded_overrides(),
        override_layers: Vec::new(),
    };
    let layers = composition_for_export(&target)?;
    let crates = match collect_verified_crates(&layers) {
        Ok(c) => c,
        Err(e) if e.to_string().contains("carries no `crate` entries") => {
            println!(
                "lockfile {}: parsed {} package(s); layer {} pins no crates, so this check \
                 asserted nothing",
                path.display(),
                locked.len(),
                resolved.layer.layer
            );
            return Ok(());
        }
        Err(e) => {
            return Err(e).context(
                "cannot read the pinned layer's crates, so the lockfile CANNOT be checked \
                 — refusing to report agreement",
            );
        }
    };
    let found = varve_core::lockpin::disagreements(&crates, &locked);
    if found.is_empty() {
        println!(
            "lockfile {} agrees with layer {} ({} pinned crate(s) checked against {} package(s))",
            path.display(),
            resolved.layer.layer,
            crates.len(),
            locked.len()
        );
        return Ok(());
    }
    for d in &found {
        eprintln!("  {d}");
    }
    bail!(
        "{} package(s) in {} disagree with layer {} (REQ-LOCKPIN-001) — re-resolve against the \
         pinned layer, or move the pin",
        found.len(),
        path.display(),
        resolved.layer.layer
    );
}

/// Verify every layer a composition includes, each against ITS OWN realm's
/// trust root (REQ-COMPOSE-001). The including layer's root does not speak for
/// another realm — that separation is the whole reason composition exists
/// rather than merging tools into one layer.
fn verify_composition(
    ctx: &ProjectCtx,
    store: &Store,
    layer: &varve_core::store::InstalledLayer,
) -> anyhow::Result<()> {
    let mut ancestors = Vec::new();
    let mut verified = std::collections::BTreeSet::new();
    verify_composition_inner(ctx, store, layer, &mut ancestors, &mut verified)
}

/// The recursive half, carrying the ancestor path. The guards are NOT optional:
/// without them `verify --all` walked a self-referencing store entry until the
/// stack was exhausted and the process aborted (found by re-verification).
/// Resolution refuses such a graph, so verify must reach the same verdict —
/// "refused" and "followed until it crashes" are not the same answer, least of
/// all in the command whose job is to inspect adversarial store state.
///
/// `ancestors` is a PATH — pushed on the way down and popped on the way back up
/// — and `verified` is a separate set of layers already checked. Conflating the
/// two is the bug this function shipped with from v0.23.0 until v0.27.0: a
/// single insert-only set meant a DIAMOND (two layers sharing a base, the most
/// ordinary composition there is) was reported as a cycle, so `varve verify`
/// exited 1 on a store that `install`, `run`, `which` and every export handled
/// correctly. `compose::walk` had already been fixed for exactly this; this is
/// an independent reimplementation that kept the bug, and `walk_composition`
/// carries a comment warning against reintroducing it. It was found by a
/// persona audit driving the real binary — the two CLI tests below are the
/// regression proof.
fn verify_composition_inner(
    ctx: &ProjectCtx,
    store: &Store,
    layer: &varve_core::store::InstalledLayer,
    ancestors: &mut Vec<String>,
    verified: &mut std::collections::BTreeSet<String>,
) -> anyhow::Result<()> {
    if ancestors.contains(&layer.digest) {
        bail!(
            "composition cycle while verifying: layer {} ({}) reappears on its own path — \
             refusing to follow it",
            layer.layer,
            layer.digest
        );
    }
    // Already checked by another path through the graph. Its signature does not
    // become less valid for being reachable twice, and re-verifying it would
    // print the same line again (it did).
    if !verified.insert(layer.digest.clone()) {
        return Ok(());
    }
    if ancestors.len() > varve_core::compose::MAX_DEPTH {
        bail!(
            "composition is more than {} layers deep while verifying — refusing to walk further",
            varve_core::compose::MAX_DEPTH
        );
    }
    ancestors.push(layer.digest.clone());
    let result = verify_composition_includes(ctx, store, layer, ancestors, verified);
    ancestors.pop();
    result
}

/// The body of the walk, split out so the caller can pop `ancestors` on every
/// path out of it — including the error paths. A `?` that skipped the pop would
/// leave a stale ancestor behind and turn a later sibling into a false cycle.
fn verify_composition_includes(
    ctx: &ProjectCtx,
    store: &Store,
    layer: &varve_core::store::InstalledLayer,
    ancestors: &mut Vec<String>,
    verified: &mut std::collections::BTreeSet<String>,
) -> anyhow::Result<()> {
    let Ok(bytes) = std::fs::read(layer.root.join("layer.json")) else {
        return Ok(());
    };
    let view = varve_core::compose::view(&bytes)?;
    if view.includes.is_empty() {
        return Ok(());
    }
    let cwd = std::env::current_dir().context("cannot determine working directory")?;
    for inc in &view.includes {
        let Some((owner, entry)) = store.find_anywhere(&inc.digest)? else {
            bail!(
                "layer {} composes {}, which is not installed — `varve install` it, then re-verify",
                layer.layer,
                inc.layer.clone().unwrap_or_else(|| inc.digest.clone())
            );
        };
        // Whose root vouches for this layer? The include names a realm, and
        // that realm's root is authoritative for it — not ours.
        let verifier = match &inc.realm {
            Some(name) => {
                let realm = varve_core::resolve_realm(&cwd, name).with_context(|| {
                    format!(
                        "layer {} composes a layer from realm '{name}', but that realm is not                          defined here — add it to varve-realms.toml so its trust root can                          verify what it vouches for",
                        layer.layer
                    )
                })?;
                varve_core::PinnedKeyVerifier::from_trust(realm_trust(&realm)?)
            }
            // No realm named: the including layer's own root applies.
            None => ctx_verifier(ctx)?,
        };
        // How the root was chosen, in words a reader can act on. `<including
        // layer's>` used to leak into BOTH messages verbatim — an unrendered
        // template placeholder in the output of the command whose whole job is
        // to be believed (varve#78).
        let vouched_by = match &inc.realm {
            Some(name) => format!("realm '{name}'"),
            None => "this project's own trust root (the include names no realm)".to_string(),
        };
        let checked =
            varve_core::verify_installed(store, &entry, &verifier, &entry.verify_platform())
                .with_context(|| {
                    let mut msg = format!(
                        "composed layer {} failed verification against {vouched_by}",
                        entry.layer
                    );
                    // The commonest cause is not tampering. An `[[include]]`
                    // with no `realm` is checked against the PIN's root, so a
                    // layer another realm signed — the entire point of
                    // composition — is accused of a bad signature. Say so, or
                    // the reader goes hunting for an attacker.
                    if inc.realm.is_none() {
                        msg.push_str(
                            ". If the included layer comes from a DIFFERENT realm, this is the \
                             expected result of an `[[include]]` with no `realm =` — its own \
                             realm's root is the one that vouches for it. Add `realm` to the \
                             include and re-deposit; the annotation is inside the signed payload, \
                             so it cannot be added afterwards",
                        );
                    }
                    msg
                })?;
        println!(
            "  composes {} {} — verified against {vouched_by}: {checked} tool(s) match",
            entry.layer, entry.digest,
        );
        // Composition is a graph: verify what this layer composes too, on a
        // path that remembers where it has been.
        verify_composition_inner(ctx, &owner, &entry, ancestors, verified)?;
    }
    Ok(())
}

/// The subcommand that PRODUCES a declared export kind.
///
/// Not `format!("export-{kind}")`: `bazel-registry` is produced by
/// `varve export-bazel`, so the obvious spelling would print a command that
/// does not exist in the message whose only job is telling the reader what to
/// run. `docs_names_the_producing_command_for_every_export_kind` asserts each
/// of these against the real subcommand list.
fn producing_command(kind: varve_core::ExportKind) -> &'static str {
    match kind {
        varve_core::ExportKind::Cargo => "export-cargo",
        varve_core::ExportKind::CratesVendor => "export-crates-vendor",
        varve_core::ExportKind::BazelRegistry => "export-bazel",
        varve_core::ExportKind::BazelDistdir => "export-bazel-distdir",
        varve_core::ExportKind::Vsix => "export-vsix",
        varve_core::ExportKind::Sdk => "export-sdk",
        varve_core::ExportKind::Wit => "export-wit",
        varve_core::ExportKind::ZephyrModule => "export-zephyr-modules",
    }
}

/// Check every export the PIN declares, without being told to
/// (REQ-EXPORTDECL-001 clause 3).
///
/// `--export DIR` catches a stale export only for a directory someone
/// remembered to name, so the set of checked exports lived in a CI script or a
/// shell history rather than in the repository. Declared means checked: each
/// `[[export]]` is looked at on every `verify`, and anything but `Current`
/// fails. A declared directory that is ABSENT is a failure and not a warning —
/// "I forgot to generate it" and "it is stale" are the same severity to anyone
/// relying on the export.
fn verify_declared_exports(ctx: &ProjectCtx, store: &Store) -> anyhow::Result<()> {
    if ctx.pin.exports.is_empty() {
        return Ok(());
    }
    let resolved = varve_core::resolve(&ctx.pin, store)?;
    let current = resolved.layer.digest.clone();
    let overrides = resolved.recorded_overrides();
    let mut faults = Vec::new();
    for decl in &ctx.pin.exports {
        let dir = decl.dir(&ctx.root);
        let status = varve_core::check_declared_export(decl, &ctx.root, &current, &overrides);
        match status {
            varve_core::DeclaredExportStatus::Current => println!(
                "declared export {} ({}) — fresh: bound to the layer the pin resolves{}",
                dir.display(),
                decl.kind,
                // Current means the stamp was readable a moment ago.
                varve_core::exportstamp::read_stamp(&dir)
                    .map(|s| ambient_sentence(&s.ambient_tools, "the session that produced it"))
                    .unwrap_or_default()
            ),
            varve_core::DeclaredExportStatus::Missing => faults.push(format!(
                "{} ({}) — MISSING: varve.toml declares this export and there is no \
                 .varve-export.json in it. Generate it with `varve {} --out {}`.",
                dir.display(),
                decl.kind,
                producing_command(decl.kind),
                decl.out
            )),
            varve_core::DeclaredExportStatus::Stale { stamped, current } => faults.push(format!(
                "{} ({}) — STALE: stamped from {stamped}; the pin now resolves {current}. \
                 Re-run the export against the current pin.",
                dir.display(),
                decl.kind
            )),
            varve_core::DeclaredExportStatus::KindMismatch { declared, stamped } => {
                faults.push(format!(
                    "{} — DECLARED as a {declared} export but stamped {stamped}: the declared \
                     export was never produced there, and the {stamped} export's freshness says \
                     nothing about it",
                    dir.display()
                ))
            }
            varve_core::DeclaredExportStatus::ContentDrift(d) => faults.push(format!(
                "{} ({}) — CONTENT CHANGED: {d}. The directory no longer holds what the export \
                 wrote; re-run `varve {} --out {}`.",
                dir.display(),
                decl.kind,
                producing_command(decl.kind),
                decl.out
            )),
            varve_core::DeclaredExportStatus::Unverifiable => faults.push(format!(
                "{} ({}) — UNVERIFIABLE: the stamp predates content digests, so nothing records \
                 what this directory held. Re-export with `varve {} --out {}`.",
                dir.display(),
                decl.kind,
                producing_command(decl.kind),
                decl.out
            )),
            varve_core::DeclaredExportStatus::Unreadable(why) => faults.push(format!(
                "{} ({}) — UNREADABLE stamp: {why}. Re-running the export is not the fix for a \
                 permissions fault or a truncated file.",
                dir.display(),
                decl.kind
            )),
        }
    }
    if !faults.is_empty() {
        bail!(
            "{} declared export(s) in {} are not current (REQ-EXPORTDECL-001):\n\n{}",
            faults.len(),
            ctx.root.join(varve_core::discover::PIN_FILE).display(),
            faults.join("\n\n")
        );
    }
    Ok(())
}

/// Check committed export directories against the current pin's manifest digest
/// (REQ-EXPORT-SYNC-001). A stamp that names a different layer than the pin now
/// resolves is stale; an absent or malformed stamp is not a verified export.
/// Any of these fails the command — the whole point is a loud CI gate.
fn verify_exports(
    current_digest: &str,
    current_overrides: &[varve_core::overrides::RecordedOverride],
    exports: &[PathBuf],
) -> anyhow::Result<()> {
    use varve_core::exportstamp::{
        ContentStatus, ExportStatus, read_stamp, status, verify_content,
    };
    let mut faults = Vec::new();
    for dir in exports {
        let stamp = read_stamp(dir)?;
        if let ExportStatus::Stale { stamped, current } =
            status(&stamp, current_digest, current_overrides)
        {
            eprintln!(
                "export {} — STALE: stamped from layer {} ({stamped}); the pin now \
                 resolves {current}. Re-run the export against the current pin.",
                dir.display(),
                stamp.layer
            );
            faults.push(format!("{} (stale)", dir.display()));
            continue;
        }
        // Fresh against the pin says the directory was written from this layer.
        // It does not say the directory still holds what was written, so
        // re-hash it (varve#288).
        match verify_content(dir, &stamp)? {
            ContentStatus::Intact => println!(
                "export {} — fresh: bound to layer {} ({}); {} file(s) unchanged{}",
                dir.display(),
                stamp.layer,
                stamp.kind,
                stamp.files.len(),
                ambient_sentence(&stamp.ambient_tools, "the session that produced it")
            ),
            ContentStatus::Unverifiable => {
                eprintln!(
                    "export {} — UNVERIFIABLE: the stamp predates content digests, so nothing \
                     records what this directory held. A re-export (run the export command \
                     again) writes a verifiable stamp.",
                    dir.display()
                );
                faults.push(format!("{} (unverifiable)", dir.display()));
            }
            ContentStatus::Drifted(d) => {
                eprintln!(
                    "export {} — CONTENT CHANGED: {d}. The directory no longer holds what \
                     the export wrote; re-run the export.",
                    dir.display()
                );
                faults.push(format!("{} ({d})", dir.display()));
            }
        }
    }
    if !faults.is_empty() {
        bail!(
            "{} export(s) failed verification (REQ-EXPORT-SYNC-001, REQ-EXPORTDECL-001): {}",
            faults.len(),
            faults.join("; ")
        );
    }
    Ok(())
}

/// The core root: `$VARVE_ROOT` for tests and unusual setups, `~/.varve`
/// otherwise. Deliberately not configurable from the pin — the pin names a
/// layer, never where layers live.
fn store_root() -> anyhow::Result<PathBuf> {
    if let Some(root) = std::env::var_os("VARVE_ROOT") {
        return Ok(PathBuf::from(root));
    }
    let home = std::env::var_os("HOME").context("HOME is not set and VARVE_ROOT is not set")?;
    Ok(PathBuf::from(home).join(".varve"))
}

/// The pin, and the directory that holds it — the PROJECT ROOT.
///
/// The root is not a convenience: every `[[export]]` destination and every
/// `[export.env]` script is declared RELATIVE to it (REQ-EXPORTDECL-001
/// clause 2), so resolving one against the working directory instead would make
/// `varve verify` pass or fail depending on which subdirectory it was run from.
fn load_pin() -> anyhow::Result<(Pin, PathBuf)> {
    let cwd = std::env::current_dir().context("cannot determine working directory")?;
    let Some(path) = discover::find_pin(&cwd) else {
        bail!(
            "no varve.toml found walking up from {} — this project has no pinned layer. \
             Create varve.toml next to your rust-toolchain.toml to pin one.",
            cwd.display()
        );
    };
    let root = path
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let pin =
        Pin::load(&path).with_context(|| format!("cannot load the pin {}", path.display()))?;
    Ok((pin, root))
}

/// `varve record-toolchain` (REQ-PINCHECK-001).
fn record_toolchain(
    store: &Store,
    project: &str,
    tools: &[String],
    out: &std::path::Path,
) -> anyhow::Result<()> {
    let answer = write_record(store, project, tools, out);
    // Said also when no record could be written.
    println!("{}", varve_core::toolchain::not_checked_line());
    answer
}

fn write_record(
    store: &Store,
    project: &str,
    tools: &[String],
    out: &std::path::Path,
) -> anyhow::Result<()> {
    use varve_core::toolchain::{FORMAT, NOT_CHECKED, Record};
    let ctx = dispatch_ctx(store)?;
    let resolved = resolve(&ctx.pin, &ctx.store)?;
    vouch_for_resolved(&ctx, &resolved)?;
    let mut used = Vec::new();
    for spec in tools {
        let (name, path) = match spec.split_once('=') {
            Some((name, path)) => (name, Some(path)),
            None => (spec.as_str(), None),
        };
        if name.is_empty() || name.contains('/') {
            bail!("--tool {spec}: give the name the build uses, such as `loom` or `loom=PATH`");
        }
        let theirs = signed_source(&ctx, &resolved, name);
        used.push(used_tool(&ctx, &resolved, name, path, theirs));
    }
    let names: Vec<String> = used.iter().map(|t| t.tool.clone()).collect();
    let search = outside_installs(&ctx.root, &names);
    let record = Record {
        format: FORMAT,
        project: project.to_string(),
        commit: git_in(&ctx.root, &["rev-parse", "HEAD"])
            .ok()
            .map(|b| String::from_utf8_lossy(&b).trim().to_string()),
        recorded_on: today_rfc3339().chars().take(10).collect(),
        platform: varve_core::host_platform(),
        layer: resolved.layer.layer.to_string(),
        layer_digest: resolved.layer.digest.clone(),
        tools: used,
        search_error: search.as_ref().err().cloned(),
        outside_installs: search.ok(),
        not_checked: NOT_CHECKED.iter().map(|s| s.to_string()).collect(),
    };
    let text = serde_json::to_string_pretty(&record).expect("a record serialises") + "\n";
    std::fs::write(out, text).with_context(|| format!("cannot write {}", out.display()))?;
    print!("{}", describe_record(&record));
    print!("{}", describe_rest(&record));
    println!("recorded in {}", out.display());
    Ok(())
}

/// The trust that vouches for a layer of `realm`: the pin's own, or that of
/// the realm a composition names.
fn trust_for(ctx: &ProjectCtx, realm: &str) -> Option<varve_core::keyroles::RealmTrust> {
    match ctx.realm.as_ref().filter(|r| r.name != realm) {
        Some(_) => realm_trusts(&ctx.root).ok()?.remove(realm),
        None => ctx_trust(ctx).ok(),
    }
}

fn git_in(dir: &std::path::Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        let why = String::from_utf8_lossy(&out.stderr);
        Err(why.split_whitespace().collect::<Vec<_>>().join(" "))
    }
}

/// The repository's build files that fetch a tool themselves, or why they
/// could not be searched, which the comparison counts as a failure.
fn outside_installs(
    root: &std::path::Path,
    tools: &[String],
) -> Result<Vec<varve_core::toolchain::OutsideInstall>, String> {
    // The whole repository: a pin in a subdirectory shares its workflows.
    let top = git_in(root, &["rev-parse", "--show-toplevel"])?;
    // Paths are bytes: one read as text and changed on the way is a file that
    // "is not there".
    let path_of = |bytes: &[u8]| {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
    };
    let top = path_of(top.strip_suffix(b"\n").unwrap_or(&top));
    let mut found = Vec::new();
    // Each entry reads `<mode> <object> <stage>\t<path>`.
    let listing = git_in(&top, &["ls-files", "--stage", "-z"])?;
    for entry in listing.split(|b| *b == 0).filter(|f| !f.is_empty()) {
        let odd = || "git lists its files in an unknown form".to_string();
        let tab = entry.iter().position(|b| *b == b'\t').ok_or_else(odd)?;
        let (about, file) = (String::from_utf8_lossy(&entry[..tab]), &entry[tab + 1..]);
        let path = top.join(path_of(file));
        let file = String::from_utf8_lossy(file);
        // A submodule or a link to a directory holds no lines of its own.
        if about.starts_with("160000 ") || path.is_dir() {
            continue;
        }
        let text = match std::fs::read(&path) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            // Tracked and not there, as in a sparse checkout: the job that runs
            // it has it all the same, so it is read from git. The name decides
            // whether it is worth asking for.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !varve_core::toolchain::is_build_file(&file, "#!") {
                    continue;
                }
                let object = about.split(' ').nth(1).ok_or_else(odd)?;
                let bytes = git_in(&top, &["cat-file", "blob", object])
                    .map_err(|e| format!("{file}: {e}"))?;
                String::from_utf8_lossy(&bytes).into_owned()
            }
            Err(e) => return Err(format!("{file}: {e}")),
        };
        if varve_core::toolchain::is_build_file(&file, &text) {
            found.extend(varve_core::toolchain::outside_installs(&file, &text, tools));
        }
    }
    Ok(found)
}

/// Which file runs when the build says `name`, and whether a verified layer
/// signed those bytes for that tool.
fn used_tool(
    ctx: &ProjectCtx,
    resolved: &varve_core::Resolved,
    name: &str,
    given: Option<&str>,
    theirs: Option<SignedTool>,
) -> varve_core::toolchain::UsedTool {
    let mut used = varve_core::toolchain::UsedTool {
        tool: name.to_string(),
        path: None,
        sha256: None,
        version: None,
        from: None,
        undetermined: None,
    };
    let pinned = dispatch_target(resolved, name).map(|(_, path)| path.to_path_buf());
    let found = match given {
        Some(path) => Some(PathBuf::from(path)),
        None => varve_core::shadow::resolve_in(std::env::var_os("PATH").as_deref(), name),
    };
    // Not on PATH at all: `varve run` is the only way the build can reach it.
    let path = match found {
        Some(path) if !is_shim_for(ctx, &path, name, pinned.as_deref()) => path,
        _ => match &pinned {
            Some(path) => path.clone(),
            None => {
                used.undetermined = Some("it is neither on PATH nor in the pinned layer".into());
                return used;
            }
        },
    };
    let read = std::fs::read(&path).map_err(|e| e.to_string());
    let sha256 = match read {
        Ok(_) if !executable(&path) => Err("it is not executable".to_string()),
        Ok(bytes) => Ok(varve_core::manifest_digest(&bytes)),
        Err(e) => Err(e),
    };
    let sha256 = match sha256 {
        Ok(sha256) => sha256,
        Err(why) => {
            used.undetermined = Some(format!("{}: {why}", path.display()));
            return used;
        }
    };
    if let Some(theirs) = theirs
        && theirs.digest == sha256
    {
        used.from = Some(theirs.source);
        used.version = theirs.version;
    }
    used.path = Some(path.display().to_string());
    used.sha256 = Some(sha256);
    used
}

#[cfg(unix)]
fn executable(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn executable(_: &std::path::Path) -> bool {
    true
}

/// Does running `path` make a varve dispatch `name` to `pinned`?
///
/// A shim is this varve or another one under the tool's name. For another one
/// the file name is only a hint, so it is asked which file it would run.
fn is_shim_for(
    ctx: &ProjectCtx,
    path: &std::path::Path,
    name: &str,
    pinned: Option<&std::path::Path>,
) -> bool {
    // A shim dispatches by the name it is called under.
    if name == "varve" || path.file_name() != Some(name.as_ref()) {
        return false;
    }
    let same_file = |a: &std::path::Path, b: &std::path::Path| {
        let size = |p| std::fs::metadata(p).map(|m| m.len()).ok();
        size(a).is_some() && size(a) == size(b) && std::fs::read(a).ok() == std::fs::read(b).ok()
    };
    if std::env::current_exe().is_ok_and(|me| same_file(path, &me)) {
        return true;
    }
    // Every link on the way counts: loom -> varve -> varve-0.49.0.
    let mut link = path.to_path_buf();
    let mut called_varve = false;
    for _ in 0..16 {
        let Ok(to) = std::fs::read_link(&link) else {
            break;
        };
        link = link.parent().map_or(to.clone(), |dir| dir.join(&to));
        called_varve |= link
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("varve"));
    }
    if !called_varve {
        return false;
    }
    let answer = std::process::Command::new(&link)
        .args(["which", name])
        .current_dir(&ctx.root)
        .output();
    answer.is_ok_and(|a| {
        let said = String::from_utf8_lossy(&a.stdout);
        a.status.success() && said.lines().next().map(std::path::Path::new) == pinned
    })
}

/// What a verified layer signs for one tool.
struct SignedTool {
    source: varve_core::toolchain::Source,
    version: Option<String>,
    /// For this machine.
    digest: String,
}

/// The layer that provides the pinned `name`, the version it states and the
/// digests it signs. `None` unless the layer verifies against its own realm's
/// root and the stored file is what it signed.
fn signed_source(
    ctx: &ProjectCtx,
    resolved: &varve_core::Resolved,
    name: &str,
) -> Option<SignedTool> {
    let (_, pinned) = dispatch_target(resolved, name)?;
    let (provider, _) = resolved
        .qualified
        .iter()
        .find(|(p, path)| p.tool == name && path == pinned)?;
    let (_, layer) = ctx.store.find_anywhere(&provider.digest).ok()??;
    let trust = trust_for(ctx, &provider.realm)?;
    let verifier = varve_core::PinnedKeyVerifier::from_trust(trust);
    let platform = varve_core::host_platform();
    let varve_core::consumer::PayloadStatus::Verified { digest, .. } =
        varve_core::consumer::payload_status(&ctx.store, &layer, &verifier, name, &platform)
    else {
        return None;
    };
    let manifest = std::fs::read(layer.root.join("layer.json")).ok()?;
    let manifest = varve_core::LayerManifest::parse(&manifest).ok()?;
    // By name as well: two tools may share their bytes and not their version.
    let entries: Vec<_> = manifest
        .entries
        .iter()
        .filter(|e| e.annotations.get("eu.pulseengine.tool").map(String::as_str) == Some(name))
        .collect();
    Some(SignedTool {
        source: varve_core::toolchain::Source {
            realm: provider.realm.clone(),
            layer: provider.layer.clone(),
            digest: provider.digest.clone(),
        },
        version: entries
            .iter()
            .find(|e| e.digest == digest)
            .and_then(|e| e.annotations.get("eu.pulseengine.tool.version").cloned()),
        digest,
    })
}

/// What a record holds beside the tools, so that nobody reads three clean
/// lines and misses the rest. The lines come from the project's files.
fn describe_rest(r: &varve_core::toolchain::Record) -> String {
    use varve_core::one_line;
    let mut out = String::new();
    match &r.outside_installs {
        None => out.push_str(&format!(
            "  the build files could not be searched: {}\n",
            one_line(r.search_error.as_deref().unwrap_or("?"))
        )),
        Some(lines) if !lines.is_empty() => {
            out.push_str(&format!(
                "  {} line(s) of the build files get a tool from elsewhere:\n",
                lines.len()
            ));
            for l in lines {
                let from = format!("{}:{} {}", l.file, l.line, l.text);
                out.push_str(&format!("    {}\n", one_line(&from)));
            }
        }
        Some(_) => {}
    }
    out
}

/// A record comes from another repository, so each of its lines is cleaned.
fn describe_record(r: &varve_core::toolchain::Record) -> String {
    use varve_core::one_line;
    let head = format!("{} on {}, layer {}", r.project, r.platform, r.layer);
    let mut out = one_line(&head) + "\n";
    for t in &r.tools {
        let line = match (&t.undetermined, &t.from, &t.sha256) {
            (Some(why), _, _) => format!("could not be determined: {why}"),
            (None, Some(from), Some(sha)) => format!(
                "{} {sha} from layer {} (realm '{}')",
                t.version.as_deref().unwrap_or("?"),
                from.layer,
                from.realm
            ),
            (None, _, sha) => format!(
                "{} {} NOT the pinned layer's",
                sha.as_deref().unwrap_or("?"),
                t.path.as_deref().unwrap_or("?")
            ),
        };
        out.push_str(&format!("  {}\n", one_line(&format!("{} {line}", t.tool))));
    }
    out
}

/// `varve compare-toolchains` (REQ-PINCHECK-001).
fn compare_toolchains(
    files: &[PathBuf],
    demand: &varve_core::toolchain::Demand<'_>,
    exceptions: Option<&std::path::Path>,
    json: bool,
) -> anyhow::Result<()> {
    let answer = compare_records(files, demand, exceptions, json);
    // Said whatever the answer is, and also when there is none: nobody may
    // take "identical" for more than it is.
    let line = varve_core::toolchain::not_checked_line();
    if json {
        eprintln!("{line}");
    } else {
        println!("{line}");
    }
    answer
}

fn compare_records(
    files: &[PathBuf],
    demand: &varve_core::toolchain::Demand<'_>,
    exceptions: Option<&std::path::Path>,
    json: bool,
) -> anyhow::Result<()> {
    use varve_core::toolchain;
    let read = |p: &std::path::Path| {
        std::fs::read(p).with_context(|| format!("cannot read {}", p.display()))
    };
    let mut records = Vec::new();
    for file in files {
        let record =
            toolchain::Record::parse(&read(file)?).with_context(|| file.display().to_string())?;
        records.push(record);
    }
    let exceptions = match exceptions {
        Some(file) => {
            let text = String::from_utf8(read(file)?).context("the exceptions are not UTF-8")?;
            toolchain::parse_exceptions(&text).with_context(|| file.display().to_string())?
        }
        None => Vec::new(),
    };
    let result = toolchain::compare(&records, demand, &exceptions);
    if json {
        let report = serde_json::json!({
            "command": "compare-toolchains",
            "identical": result.is_identical(),
            "passes": result.passes(),
            "not_checked": toolchain::NOT_CHECKED,
            "projects": demand.projects,
            "tools": demand.tools,
            "result": result,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("report serialises")
        );
    } else {
        for r in &records {
            print!("{}", describe_record(r));
        }
        for e in &result.excused {
            println!(
                "accepted until {}: {}\n  because: {}",
                e.expires,
                finding_line(&e.finding),
                varve_core::one_line(&e.reason)
            );
        }
        for idle in &result.idle_exceptions {
            println!("note: the exception for {}", varve_core::one_line(idle));
        }
    }
    if !result.passes() {
        bail!(
            "these projects do not build with identical tools:\n  {}",
            result
                .findings
                .iter()
                .map(finding_line)
                .collect::<Vec<_>>()
                .join("\n  ")
        );
    }
    if !json {
        let compared = format!(
            "{} project(s), {} tool(s)",
            demand.projects.len(),
            demand.tools.len()
        );
        match result.excused.len() {
            0 => println!("identical: {compared}"),
            n => println!("identical except for {n} accepted difference(s): {compared}"),
        }
    }
    Ok(())
}

fn finding_line(f: &varve_core::toolchain::Finding) -> String {
    let line = if f.tool == varve_core::toolchain::WHOLE {
        format!("{}: {}", f.project, f.what)
    } else {
        format!("{}: {}: {}", f.project, f.tool, f.what)
    };
    varve_core::one_line(&line)
}

fn which(store: &Store, tool: &str) -> anyhow::Result<()> {
    note_live_tree();
    let ctx = dispatch_ctx(store)?;
    let resolved = resolve(&ctx.pin, &ctx.store)?;
    vouch_for_resolved(&ctx, &resolved)?;
    let asked = tool.to_string();
    refuse_unreachable_override(&resolved, tool)?;
    let Some((tool, path)) = dispatch_target(&resolved, tool) else {
        // "is not part of layer" was FALSE for a held payload: the layer holds
        // it, verifies it, and hands it to an export adapter — it is simply not
        // DISPATCHED by name (REQ-INSPECT-001 clause 3). Saying a `wit` package
        // is not in the layer sends the reader to re-deposit something that is
        // already there.
        if let Some((kind, version, in_layer)) = held_payload(&ctx.store, &resolved.layer, tool) {
            bail!(
                "'{tool}' is a HELD `{kind}` payload{version} of layer {in_layer}, not a \
                 dispatched tool — varve stores and verifies it but does not put it on PATH. \
                 Only a `tool` is dispatched by name. Run `varve inspect` to see every \
                 payload, or the matching `varve export-*` to materialise this one.",
                version = match version {
                    Some(v) => format!(" ({v})"),
                    None => String::new(),
                },
            );
        }
        // The layer carries it — for other platforms only (REQ-PLATFORM-001).
        // "Not part of layer" would be false; name the platform instead.
        if let Some(gap) = varve_core::platform_gap(&ctx.pin, &resolved.layer, &ctx.store, tool) {
            bail!("{gap}. `varve inspect` lists every payload, dispatched and held.");
        }
        bail!(
            "tool '{tool}' is not part of layer {} as pinned here — the pin exposes: {}. \
             `varve inspect` lists every payload, dispatched and held.",
            resolved.layer.layer,
            addressable(&resolved)
        );
    };
    // STDOUT is the path and NOTHING else, because that is what a caller
    // captures: `M=$(varve which synth)` must yield something executable
    // (REQ-WHICHSTDOUT-001).
    //
    // This used to print the provenance to stdout too, under a comment
    // claiming scripts kept working and another saying "the first two lines
    // are what scripts capture". A script captures ALL of them. A consumer's
    // build script took the two-line value, found it was not a binary, fell
    // through to whatever was on PATH, and died naming a version nobody had
    // pinned (#102) — the mixed-toolchain failure varve exists to close,
    // caused by the command whose job is closing it.
    //
    // Provenance moves to stderr: still in front of a human at a terminal,
    // out of the way of command substitution.
    println!("{}", path.display());
    eprintln!(
        "layer {} ({}) {}",
        resolved.layer.layer, resolved.layer.channel, resolved.layer.digest
    );
    // REQ-OVERRIDE-001 clause 3: a MIXED toolchain is never reported as the
    // pinned layer. The asked tool, if overridden, names BOTH layers: the one
    // its bytes come from and the pinned one it replaces.
    if resolved.is_mixed() {
        if let Some(o) = resolved.overrides.iter().find(|o| o.tool == tool) {
            eprintln!(
                "MIXED: '{tool}' is overridden — it runs from layer {} ({}) {}, not from the \
                 pinned layer {} {}",
                o.layer.layer,
                o.layer.channel,
                o.layer.digest,
                resolved.layer.layer,
                resolved.layer.digest
            );
        }
        eprintln!(
            "MIXED toolchain: {} (VARVE_OVERRIDES={})",
            varve_core::overrides::identity(
                &resolved.layer.layer.to_string(),
                &resolved.recorded_overrides()
            ),
            varve_core::overrides::env_value(&resolved.recorded_overrides())
        );
    }
    // The line above names the layer the PIN resolves to, which for a composed
    // tool is not the layer that owns the binary (`docs composition` says so).
    // Someone who ASKED qualified is asking precisely about a provider, so name
    // it — also on stderr, for the same reason.
    if asked.contains('/')
        && let Some((provider, _)) = resolved
            .qualified
            .iter()
            .find(|(p, _)| p.qualified().as_deref() == Some(asked.as_str()))
    {
        eprintln!(
            "provided by realm '{}' layer {} {}",
            provider.realm, provider.layer, provider.digest
        );
    }
    // …but the answer to "which binary runs here" is false if PATH disagrees,
    // and that is the README's own words for this command (varve#66).
    let me = std::env::current_exe().ok();
    if let varve_core::shadow::Shadowing::Shadowed { found } = varve_core::shadow::check(
        std::env::var_os("PATH").as_deref(),
        tool,
        path,
        me.as_deref(),
    ) {
        // …and a declared sourced export is not a hijack (REQ-EXPORTDECL-001
        // clause 5). `verify` consults the declaration, so this must too, or
        // the two commands contradict each other on one PATH.
        match varve_core::classify_shadowing(&ctx.pin, &ctx.root, &found) {
            varve_core::ShadowDeclaration::Expected(decl) => eprintln!(
                "note: {} comes from the {} export declared `before-shims` in varve.toml",
                found.display(),
                decl.out
            ),
            _ => eprintln!(
                "warning: {}",
                varve_core::shadow::describe(tool, path, &found)
            ),
        }
    }
    Ok(())
}

fn list(store: &Store) -> anyhow::Result<()> {
    // Walk the top-level core AND every realm partition. Realms partition the
    // core by trust-root fingerprint, so listing only the top level made
    // realm-installed layers invisible: `list` printed "no layers installed"
    // with exit 0 immediately after a successful install, contradicted a second
    // later by verify, which, run and sbom (REQ-STORE-001). A command that
    // reports what is installed must not depend on which realm you happen to
    // be standing in.
    let mut rows: Vec<(String, varve_core::store::InstalledLayer)> = store
        .list()?
        .into_iter()
        .map(|e| (String::new(), e))
        .collect();

    let realms_dir = store.root().join("realms");
    if let Ok(entries) = std::fs::read_dir(&realms_dir) {
        let mut partitions: Vec<std::path::PathBuf> =
            entries.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        partitions.sort();
        for part in partitions {
            let Some(fingerprint) = part.file_name().map(|f| f.to_string_lossy().into_owned())
            else {
                continue;
            };
            // Name the realm where the project can tell us; otherwise the
            // fingerprint, which is at least unambiguous.
            let label = realm_name_for(&fingerprint).unwrap_or(fingerprint);
            for entry in Store::at(&part).list().unwrap_or_default() {
                rows.push((label.clone(), entry));
            }
        }
    }

    if rows.is_empty() {
        println!("no layers installed in {}", store.root().display());
        return Ok(());
    }
    // REQ-NOPINNOTOOL-001 clause 3: an entry with no realm label is one `list`
    // found at the TOP of the core rather than under `realms/<fingerprint>` —
    // i.e. one laid down before realms existed, or installed realmless on
    // purpose. Nothing resolves it without a realmless pin naming it AND a
    // VARVE_TRUST_ROOT in scope (clauses 1 and 2), so a reader seeing it listed here needs
    // telling why it is not also reachable the way a realm's layers are, and
    // that varve has not quietly removed it.
    let legacy_count = rows.iter().filter(|(realm, _)| realm.is_empty()).count();
    for (realm, entry) in &rows {
        if realm.is_empty() {
            println!("{}  {}  {}", entry.layer, entry.channel, entry.digest);
        } else {
            println!(
                "{}  {}  {}  realm={realm}",
                entry.layer, entry.channel, entry.digest
            );
        }
    }
    if legacy_count > 0 {
        println!(
            "note: {legacy_count} layer(s) above are in the pre-realm store ({}): they \
             belong to no realm, so only the root VARVE_TRUST_ROOT names vouches for them; \
             varve dispatches them only for a realmless pin with that root set, and has \
             not deleted them.",
            store.root().join("core").display()
        );
    }
    Ok(())
}

/// Does this layer — or anything it composes — HOLD a payload of that name, one
/// varve stores and verifies but does not dispatch (REQ-INSPECT-001 clause 3)?
/// Returns its kind, version and the layer it is in.
///
/// Read from the SIGNED manifests rather than from `resolve()`, which unions
/// only the DISPATCHABLE entries — that is precisely why a held payload was
/// invisible to every "is it in the layer?" question varve asked, and why
/// `which` reported a `wit` package as "not part of layer".
///
/// The composition is followed for the same reason `resolve` follows it: a
/// composed layer's payloads are part of what the pin delivers, so a held
/// payload one layer down is just as present as one in the root. The first
/// version of this looked only at the root and a CLI test caught it.
///
/// Best effort by design — it only ever improves an error message. A manifest
/// that cannot be read, an include that is not installed, or a cycle all end
/// the walk and fall back to the generic refusal, rather than replacing one
/// failure with a different one. It asserts no trust it has not got: `which`
/// does not verify signatures at all, and this claims only that a name appears
/// in a manifest already reached through the pinned layer's own signed
/// `[[include]]` chain.
fn held_payload(
    store: &Store,
    layer: &varve_core::store::InstalledLayer,
    name: &str,
) -> Option<(String, Option<String>, String)> {
    let mut queue = vec![layer.clone()];
    let mut seen: Vec<String> = vec![layer.digest.clone()];
    while let Some(current) = queue.pop() {
        if seen.len() > varve_core::compose::MAX_DEPTH {
            return None;
        }
        let Ok(bytes) = std::fs::read(current.root.join("layer.json")) else {
            continue;
        };
        let Ok(manifest) = varve_core::LayerManifest::parse(&bytes) else {
            continue;
        };
        let hit = manifest.entries.iter().find_map(|e| {
            if e.annotations.get("eu.pulseengine.tool").map(String::as_str) != Some(name) {
                return None;
            }
            // A dispatchable entry is not held — if we are here at all it did
            // not resolve, and the generic message is the honest one.
            let kind = match e.kind() {
                Ok(k) if k.is_dispatchable() => return None,
                Ok(k) => k.as_str().to_string(),
                Err(varve_core::UnknownKind(raw)) => raw,
            };
            Some((
                kind,
                e.annotations.get("eu.pulseengine.tool.version").cloned(),
                current.layer.to_string(),
            ))
        });
        if hit.is_some() {
            return hit;
        }
        let Ok(view) = varve_core::compose::view(&bytes) else {
            continue;
        };
        for inc in &view.includes {
            if seen.contains(&inc.digest) {
                continue;
            }
            seen.push(inc.digest.clone());
            if let Ok(Some((_, entry))) = store.find_anywhere(&inc.digest) {
                queue.push(entry);
            }
        }
    }
    None
}

/// The realm name for a store-partition fingerprint, when this project's
/// realms file defines one that matches. Best effort: a fingerprint with no
/// local definition is still listed, under its fingerprint.
fn realm_name_for(fingerprint: &str) -> Option<String> {
    let cwd = std::env::current_dir().ok()?;
    let names = varve_core::realm::realm_names(&cwd).ok()?;
    // Live partitions first: a realm that currently owns the fingerprint gets
    // the plain name, and no retired root can shadow it.
    let realms: Vec<_> = names
        .iter()
        .filter_map(|name| varve_core::resolve_realm(&cwd, name).ok())
        .collect();
    if let Some(realm) = realms.iter().find(|r| r.fingerprint() == fingerprint) {
        return Some(realm.name.clone());
    }
    // Then partitions a retired root left behind (REQ-ROTATE-002 clause 5).
    realms.iter().find_map(|r| r.partition_label(fingerprint))
}

#[cfg(test)]
mod cli_contract_tests {
    use clap::CommandFactory;

    /// Every subcommand whose help text tags it `(CI)`.
    fn ci_marked() -> Vec<String> {
        super::Cli::command()
            .get_subcommands()
            .filter(|c| {
                let about = c.get_about().map(|a| a.to_string()).unwrap_or_default();
                let long = c
                    .get_long_about()
                    .map(|a| a.to_string())
                    .unwrap_or_default();
                // The tag is on the SUBCOMMAND, not on a flag inside it:
                // `sign-attestation --attach-to` is documented "(CI)" too, and
                // matching that would count a command twice.
                about.trim_start().starts_with("(CI)") || long.trim_start().starts_with("(CI)")
            })
            .map(|c| c.get_name().to_string())
            .collect()
    }

    /// Every subcommand says what it does, in its OWN words.
    ///
    /// Provoked by a defect, not by a principle: `ExportWit` was pasted into
    /// the middle of `ExportSdk`'s doc comment, so `export-wit --help`
    /// described SDK relocation and `export-sdk --help` was blank. Every gate
    /// in the repo stayed green — the docs gate checks that a TOPIC exists,
    /// which it did, and clap does not mind an undocumented variant.
    ///
    /// Blank is the signature of the mistake: a stolen doc comment leaves the
    /// item it was taken from with nothing. That makes this cheap to check and
    /// impossible to drift, which a list of expected help strings would not be.
    // rivet: verifies REQ-DOCS-001
    #[test]
    fn every_subcommand_says_what_it_does() {
        let cmd = super::Cli::command();
        let mut silent: Vec<&str> = Vec::new();
        let mut n = 0;
        for sub in cmd.get_subcommands() {
            n += 1;
            let about = sub.get_about().map(|a| a.to_string()).unwrap_or_default();
            let long = sub
                .get_long_about()
                .map(|a| a.to_string())
                .unwrap_or_default();
            if about.trim().is_empty() && long.trim().is_empty() {
                silent.push(sub.get_name());
            }
        }
        assert!(
            n >= 20,
            "the subcommand enumeration found {n} — if clap's shape changed this \
             test is measuring nothing"
        );
        assert!(
            silent.is_empty(),
            "subcommand(s) {silent:?} have no help text at all. The usual cause is \
             a new variant pasted INSIDE the previous one's doc comment, which \
             also gives the new command the wrong description — check both."
        );
    }

    // rivet: verifies REQ-CIGATE-001
    #[test]
    fn every_ci_marked_subcommand_offers_json() {
        // Clause 2, checked against clap rather than against a list somebody
        // maintains by hand. A command that GAINS the `(CI)` tag and not the
        // flag fails here — which is the only way "every (CI) command offers
        // --json" stays true after this release.
        let marked = ci_marked();
        assert!(
            marked.len() >= 7,
            "only {} subcommand(s) are tagged (CI); the producer pipeline has seven — this \
             check is reading the wrong thing: {marked:?}",
            marked.len()
        );
        let cmd = super::Cli::command();
        let mut without: Vec<&str> = Vec::new();
        for name in &marked {
            let sub = cmd
                .get_subcommands()
                .find(|c| c.get_name() == name)
                .expect("the subcommand exists");
            if !sub.get_arguments().any(|a| a.get_long() == Some("json")) {
                without.push(name);
            }
        }
        assert!(
            without.is_empty(),
            "these commands are tagged (CI) and offer no --json, so a pipeline must scrape \
             their prose (REQ-CIGATE-001 clause 2): {without:?}"
        );
    }

    // rivet: verifies REQ-CIGATE-001
    #[test]
    fn the_ci_tag_check_can_actually_find_a_command() {
        // The gate above asserts an EMPTY result over a set it computes itself.
        // If `ci_marked` silently returned nothing — a clap upgrade moving the
        // doc comment from `about` to `long_about` would do it — the assertion
        // would pass while checking nothing. Name the commands it must find.
        let marked = ci_marked();
        for expected in [
            "deposit",
            "sign-attestation",
            "sign-status",
            "sign-index",
            "attach-index",
            "attach-status",
            "sign-sums",
        ] {
            assert!(
                marked.iter().any(|m| m == expected),
                "`{expected}` is tagged (CI) in --help and the tag scan does not see it: \
                 {marked:?}"
            );
        }
    }

    // rivet: verifies REQ-INSPECT-001
    #[test]
    fn inspect_is_a_real_subcommand_with_json() {
        let cmd = super::Cli::command();
        let sub = cmd
            .get_subcommands()
            .find(|c| c.get_name() == "inspect")
            .expect("REQ-INSPECT-001 needs a command, not a flag on an existing one");
        assert!(sub.get_arguments().any(|a| a.get_long() == Some("json")));
        assert!(sub.get_arguments().any(|a| a.get_long() == Some("layer")));
    }

    fn status(counter: u64) -> varve_core::LineStatus {
        varve_core::LineStatus {
            line: "2026.10".into(),
            counter,
            issued_at: "2026-09-24T00:00:00Z".into(),
            support_until: None,
            min_counter: None,
            yanked: Default::default(),
            known_problems: Vec::new(),
        }
    }

    // rivet: verifies REQ-MIRROR-002
    #[test]
    fn the_notice_credits_a_carried_status_only_when_it_is_newer_than_the_cached_one() {
        let carried = super::status_bound(Some(status(3)), Some(status(1)));
        assert!(carried.contains("verified in this run"), "{carried}");
        assert!(carried.contains("counter 3"), "{carried}");
        assert!(
            super::status_bound(Some(status(3)), None).contains("verified in this run (counter 3)")
        );
        // Equal or older than the cache, or nothing carried: the cache bounded it.
        for (c, k) in [
            (Some(status(3)), Some(status(3))),
            (Some(status(2)), Some(status(3))),
            (None, Some(status(3))),
            (None, None),
        ] {
            assert_eq!(super::status_bound(c, k), "its cached line-status");
        }
    }
}

#[cfg(all(test, unix))]
mod run_with_signal_tests {
    // rivet: verifies REQ-RUNWITH-001
    #[test]
    fn the_signal_numbers_runwith_decides_about_are_this_platforms() {
        use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
        use varve_core::runwith as rw;
        assert_eq!(
            (rw::SIGHUP, rw::SIGINT, rw::SIGQUIT, rw::SIGTERM),
            (SIGHUP, SIGINT, SIGQUIT, SIGTERM)
        );
        // REDELIVERED: SIGHUP, SIGINT, SIGKILL, SIGPIPE, SIGALRM, SIGTERM.
        use signal_hook::consts::{SIGALRM, SIGKILL, SIGPIPE};
        assert_eq!(
            rw::REDELIVERED,
            [SIGHUP, SIGINT, SIGKILL, SIGPIPE, SIGALRM, SIGTERM]
        );
    }
}

#[cfg(test)]
mod dispatch_tests {
    use super::dispatch_tool_name;
    use std::ffi::OsStr;

    // rivet: verifies REQ-SHIM-002
    #[test]
    fn varve_invoked_as_itself_is_not_a_dispatch() {
        for own in ["varve", "/usr/local/bin/varve", "varve.exe"] {
            assert_eq!(
                dispatch_tool_name(Some(OsStr::new(own))),
                None,
                "{own} must run the CLI, not dispatch"
            );
        }
        assert_eq!(dispatch_tool_name(None), None);
    }

    // rivet: verifies REQ-SHIM-002
    #[test]
    fn a_shim_name_is_the_file_name_only() {
        assert_eq!(
            dispatch_tool_name(Some(OsStr::new("/home/u/.varve/shims/synth"))),
            Some("synth".into())
        );
        assert_eq!(
            dispatch_tool_name(Some(OsStr::new("rivet"))),
            Some("rivet".into())
        );
        // Windows shims are copies named `<tool>.exe`.
        assert_eq!(
            dispatch_tool_name(Some(OsStr::new("synth.exe"))),
            Some("synth".into())
        );
    }

    // rivet: verifies REQ-SHIM-002
    #[test]
    fn a_hostile_argv0_cannot_smuggle_a_path() {
        // argv[0] is caller-controlled: traversal and separators are refused
        // rather than turned into a lookup. (`file_name` already strips the
        // directory; these assert the remaining cases fail closed.)
        for hostile in ["..", ".", ""] {
            assert_eq!(
                dispatch_tool_name(Some(OsStr::new(hostile))),
                None,
                "{hostile:?} must not name a tool"
            );
        }
        // A traversal path yields its final component, never a path.
        let got = dispatch_tool_name(Some(OsStr::new("../../etc/passwd")));
        assert_eq!(got, Some("passwd".into()));
        assert!(!got.unwrap().contains('/'));
    }
}

#[cfg(test)]
mod trust_root_reach_tests {
    /// Every command that needs a trust root must resolve it the SAME way:
    /// the realm's root when one is pinned, the environment's only when no
    /// realm is. `varve self-update` did not. It called the env-only helper
    /// and then, when that failed, printed advice telling the user to pin a
    /// realm — which it would never read (varve#145).
    ///
    /// It hid because `self-update` skips the root entirely when the binary is
    /// already current, so the command works right up until it has something
    /// to do.
    ///
    /// This is the same shape as the v0.34.1 hub defect and the two-assembler
    /// divergence before it: two code paths for one decision, and only one of
    /// them taught the rule. So the guard is a source-level check on the
    /// class, not another test for this one instance. A new command that
    /// reaches for the env-only helper fails here until it is either changed
    /// to the realm-aware path or listed with a reason.
    ///
    /// `trust_root_bytes` is the env-only reader. Legitimate callers:
    ///   - `trust_root`      — the thin verifier wrapper over it
    ///   - `ctx_root_bytes`  — the realm-aware resolver's no-realm arm
    ///   - `root_bytes_here` — the same, for code holding no ProjectCtx
    // rivet: verifies REQ-REALM-001
    #[test]
    fn no_command_resolves_a_trust_root_without_consulting_the_realm() {
        let src = include_str!("main.rs");
        const ENV_ONLY: &str = "trust_root_bytes()";
        const ALLOWED: &[&str] = &[
            "fn trust_root(",
            "fn ctx_trust(",
            "fn trust_here(",
            // its own definition, and this check's own source text
            "fn trust_root_bytes(",
            "fn no_command_resolves_a_trust_root_without_consulting_the_realm(",
        ];

        // Which function does each call site sit in? Walk forward, tracking
        // the most recent `fn` header, so a new caller is named rather than
        // just counted.
        let mut current = "<top level>";
        let mut offenders: Vec<&str> = Vec::new();
        for line in src.lines() {
            let t = line.trim_start();
            if t.starts_with("fn ") || t.starts_with("pub fn ") {
                current = t;
            }
            if line.contains(ENV_ONLY)
                && !t.starts_with("//")
                && !t.starts_with("///")
                && !ALLOWED.iter().any(|a| current.starts_with(a))
            {
                offenders.push(current);
            }
        }
        assert!(
            offenders.is_empty(),
            "these call the env-only trust root reader directly, so a realm pin \
             cannot reach them: {offenders:?}. Use `trust_here` (realm \
             first, environment only when no realm is pinned), or add the \
             function to ALLOWED with a reason."
        );
    }
}

/// Whether the signed index names the pinned layer itself. A pin can be
/// deposited before the index that lists it is published (varve#375).
fn pin_listed(pinned: &varve_core::LayerId, index: &varve_core::LineIndex) -> bool {
    index.layers.iter().any(|l| {
        l.layer
            .parse::<varve_core::LayerId>()
            .is_ok_and(|id| &id == pinned)
    })
}

/// The `outdated` sentence when the index lists nothing newer than the pin.
/// It says only what the index establishes: a pin the index does not list is
/// never called the index's newest layer (varve#375).
fn nothing_newer(
    pinned: &varve_core::LayerId,
    realm: &str,
    line: &str,
    index: &varve_core::LineIndex,
) -> String {
    if pin_listed(pinned, index) {
        return format!(
            "{pinned} is the newest layer realm '{realm}' has signed for line {line} (index #{})",
            index.counter
        );
    }
    let last = index
        .layers
        .iter()
        .filter_map(|l| l.layer.parse::<varve_core::LayerId>().ok())
        .max()
        .map(|id| id.to_string())
        .unwrap_or_else(|| "no layer".to_string());
    format!(
        "realm '{realm}' has signed nothing newer than {pinned} for line {line} (index #{}), \
         but that index does not list {pinned} itself: its newest entry is {last}",
        index.counter
    )
}

#[cfg(test)]
mod outdated_wording_tests {
    use super::nothing_newer;

    fn index(layers: &[&str]) -> varve_core::LineIndex {
        varve_core::LineIndex {
            line: "2026.11".into(),
            counter: 16,
            issued_at: "2026-11-18T06:52:00Z".into(),
            layers: layers
                .iter()
                .enumerate()
                .map(|(i, l)| varve_core::IndexedLayer {
                    layer: (*l).into(),
                    digest: format!("sha256:{i:064}"),
                    channel: "rolling".into(),
                    counter: i as u64 + 1,
                })
                .collect(),
        }
    }

    // rivet: verifies REQ-LAYERDIFF-001
    #[test]
    fn a_pin_the_index_does_not_list_is_never_called_its_newest_layer() {
        // varve#375: covalent 2026.11.16 was deposited while the served index
        // #16 still ended at 2026.11.15, and the old sentence named 2026.11.16
        // as the newest layer index #16 signs.
        let pinned = "2026.11.16".parse().unwrap();
        let text = nothing_newer(
            &pinned,
            "covalent",
            "2026.11",
            &index(&["2026.11.14", "2026.11.15"]),
        );
        assert!(
            !text.contains("2026.11.16 is the newest layer"),
            "a pin absent from the index was called its newest layer: {text}"
        );
        assert!(text.contains("does not list 2026.11.16"), "{text}");
        assert!(text.contains("newest entry is 2026.11.15"), "{text}");
    }

    // rivet: verifies REQ-LAYERDIFF-001
    #[test]
    fn a_pin_the_index_lists_is_reported_as_its_newest_layer() {
        let pinned = "2026.11.15".parse().unwrap();
        let text = nothing_newer(
            &pinned,
            "covalent",
            "2026.11",
            &index(&["2026.11.14", "2026.11.15"]),
        );
        assert_eq!(
            text,
            "2026.11.15 is the newest layer realm 'covalent' has signed for line 2026.11 (index #16)"
        );
    }
}
