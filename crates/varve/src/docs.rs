//! Embedded, queryable documentation (REQ-DOCS-001) — modelled on `rivet docs`.
//!
//! Topics are compiled INTO the binary (`include_str!`), so `varve docs` works
//! with no files and no network — air-gapped by construction. `--format json`
//! makes the same content machine-queryable (modelled on `rivet docs`).
//! Coverage is a mechanical invariant: `varve docs check --coverage`
//! enumerates the CLI's top-level subcommands and reports any without a topic;
//! `--strict` exits non-zero, so an undocumented subcommand cannot ship (a
//! gate, not review discipline).

/// One documentation topic: a stable slug, a title, and markdown body.
#[derive(Clone, Copy)]
pub struct Topic {
    pub slug: &'static str,
    pub title: &'static str,
    pub body: &'static str,
    /// The file under `crates/varve/docs/` this body was compiled from, or
    /// `None` for a topic GENERATED from one of the binary's own tables.
    ///
    /// Recorded so `every_shipped_doc_file_is_reachable_as_a_topic` can compare
    /// the registry against the directory. `concept-root-ceremony.md` was
    /// written, shipped, and cross-referenced from two other topics while no
    /// entry here registered it: `varve docs root-ceremony` answered "unknown
    /// topic", and every gate stayed green — the coverage check only ever
    /// looked at clap subcommands and `REQUIRED_TOPICS`, so a file nothing
    /// pointed at was invisible to it. The same "gate that cannot see the
    /// thing" shape as an exit-code table nothing verifies.
    pub file: Option<&'static str>,
}

macro_rules! topic {
    ($slug:literal, $title:literal, $file:literal) => {
        Topic {
            slug: $slug,
            title: $title,
            body: include_str!(concat!("../docs/", $file)),
            file: Some($file),
        }
    };
}

/// The `inspect` topic (REQ-INSPECT-001). Written here rather than in
/// `docs/cmd-inspect.md` because the command it documents landed in the same
/// change and the docs directory is another agent's; the file-shaped topics are
/// the norm and this should join them.
const INSPECT_TOPIC: &str = r#"# inspect — what is actually in this layer

`varve list` prints layer ids. `varve sbom` collapses every non-tool payload to
a CycloneDX `library` and is blind to composition. Neither answers the question
a person actually has: *what is in here, and can I run it?*

`varve inspect` reports every payload of the pinned layer — and of every layer
it composes — with its name, version, kind and platform, and says whether varve
DISPATCHES it or merely HOLDS it.

```sh
varve inspect                     # the pinned layer, plus its composition
varve inspect --layer 2026.08.0   # a specific installed layer
varve inspect --json              # the same answer, for a pipeline
```

Nothing here touches the network: the store already holds the answer, and the
layer is re-verified against its realm's trust root before anything is printed.

## DISPATCHED and HELD

A `tool` is DISPATCHED: `varve run`, `varve which` and the PATH shims resolve it
by bare name, so a name means exactly one binary.

Every other kind is HELD. varve stores it, verifies it, and hands it to an
export adapter — it is not on your PATH and `varve which` will not find it. That
is not a defect and it is not a missing payload:

```sh
varve which my-interfaces
# error: 'my-interfaces' is a HELD `wit` payload of layer 2026.07.0 …
```

The layer holds it. It is simply not something varve dispatches. `varve inspect`
is how you see it.

## Composition

A composed layer's payloads are part of what your pin delivers, so they are part
of what `inspect` reports — each row names the layer and the realm it came from,
and the composition block lists every layer that was followed. `varve sbom` is
blind to composition; this is not.

## A MIXED toolchain

With `[toolchain.override.<tool>]` in varve.toml (REQ-OVERRIDE-001) the report
opens with `MIXED toolchain <layer>+mixed` and names the layer each overridden
tool is dispatched from. That layer's entry for the tool is listed as
DISPATCHED, and the composition's own entry for it as OVERRIDDEN: carried and
verified, not what runs. `--json` carries `state` (`pinned` or `mixed`),
`overrides`, and an `overridden` count in `summary`.
"#;

/// The embedded topic registry. Command topics use the exact clap subcommand
/// name (kebab-case) so the coverage check can match them mechanically.
///
/// Use [`topics()`], not this constant: two topics are not files at all —
/// `exit-codes` is GENERATED from the exit-code contract, so that a documented
/// table cannot drift from the binary it documents.
const EMBEDDED_TOPICS: &[Topic] = &[
    // ── concepts ──────────────────────────────────────────────────────
    topic!(
        "sdk",
        "sdk — tree-shaped payloads: Zephyr, WASI, Yocto, and why .sh is refused",
        "concept-sdk-payloads.md"
    ),
    topic!(
        "config-reference",
        "Configuration reference — every file, every field",
        "concept-config-reference.md"
    ),
    topic!(
        "bootstrap",
        "Bootstrap — getting varve itself, verified",
        "concept-install.md"
    ),
    topic!(
        "getting-started",
        "Getting started — nothing to a dispatched tool",
        "concept-getting-started.md"
    ),
    topic!(
        "pins",
        "Pins — how a project names its toolchain",
        "concept-pins.md"
    ),
    topic!("realms", "Realms — trust universes", "concept-realms.md"),
    topic!(
        "layers",
        "Layers — one signed, dated bundle per release",
        "concept-layers.md"
    ),
    topic!(
        "signing-keys",
        "Signing keys — the format, and what varve checks",
        "concept-signing-keys.md"
    ),
    topic!(
        "root-ceremony",
        "The root ceremony — generating and holding a realm root",
        "concept-root-ceremony.md"
    ),
    topic!(
        "trust-roots",
        "Trust roots — the pinned signing key",
        "concept-trust-roots.md"
    ),
    topic!(
        "payload-kinds",
        "Payload kinds — tool, crate, wit, …",
        "concept-payload-kinds.md"
    ),
    topic!("air-gap", "Air-gapped operation", "concept-air-gap.md"),
    topic!(
        "environment",
        "Environment — every variable varve reads, and precedence",
        "concept-environment.md"
    ),
    topic!(
        "own-realm",
        "Running your own realm — key to consumer, end to end",
        "concept-own-realm.md"
    ),
    topic!(
        "composition",
        "Composition — one pin, two trust universes",
        "concept-composition.md"
    ),
    topic!(
        "artifacts",
        "Shipping artifacts that are not executables",
        "concept-artifacts.md"
    ),
    topic!(
        "recovery",
        "Recovery — repairing, removing, and going back",
        "concept-recovery.md"
    ),
    topic!(
        "threat-model",
        "What verification does and does not prove",
        "concept-threat-model.md"
    ),
    topic!(
        "deploy",
        "Deploying a layer — the push, and what consumers need",
        "concept-deploy.md"
    ),
    topic!(
        "discovery",
        "Discovery — learning which layers exist, and what does not answer",
        "concept-discovery.md"
    ),
    topic!(
        "ci",
        "CI — the producer pipeline in order, and the key",
        "concept-ci.md"
    ),
    // ── one per CLI subcommand (slug == clap name) ────────────────────
    topic!("which", "which — which binary runs here", "cmd-which.md"),
    topic!("list", "list — layers in the core", "cmd-list.md"),
    topic!(
        "install",
        "install — verify and lay down the pinned layer",
        "cmd-install.md"
    ),
    topic!(
        "verify",
        "verify — re-check the pinned layer",
        "cmd-verify.md"
    ),
    topic!(
        "archive",
        "archive — export the offline core",
        "cmd-archive.md"
    ),
    topic!(
        "seed",
        "seed — layers another store installs from, offline",
        "cmd-seed.md"
    ),
    topic!(
        "run",
        "run — dispatch a tool with layer provenance",
        "cmd-run.md"
    ),
    topic!(
        "keygen",
        "keygen — mint a signing key and its public half",
        "cmd-keygen.md"
    ),
    topic!(
        "pubkey",
        "pubkey — the value a realm pins as trust-root",
        "cmd-pubkey.md"
    ),
    topic!(
        "layer-spec",
        "layer-spec — a realm's contents, from the realm's own repository (CI)",
        "cmd-layer-spec.md"
    ),
    topic!(
        "deposit",
        "deposit — assemble and sign a layer (CI)",
        "cmd-deposit.md"
    ),
    topic!(
        "export-bazel",
        "export-bazel — checksum registries",
        "cmd-export-bazel.md"
    ),
    topic!(
        "export-cargo",
        "export-cargo — a Cargo local registry",
        "cmd-export-cargo.md"
    ),
    topic!(
        "export-crates-vendor",
        "export-crates-vendor — a cargo-vendor tree",
        "cmd-export-crates-vendor.md"
    ),
    topic!(
        "export-bazel-distdir",
        "export-bazel-distdir — the air-gap Bazel distdir",
        "cmd-export-bazel-distdir.md"
    ),
    topic!(
        "export-vsix",
        "export-vsix — VS Code extensions `code` installs",
        "cmd-export-vsix.md"
    ),
    topic!(
        "export-docs",
        "export-docs — the documentation the layer pins",
        "cmd-export-docs.md"
    ),
    topic!(
        "export-wit",
        "export-wit — compose a WIT package and its dependencies",
        "cmd-export-wit.md"
    ),
    topic!(
        "export-zephyr-modules",
        "export-zephyr-modules — Zephyr modules your build adds, verified",
        "cmd-export-zephyr-modules.md"
    ),
    topic!(
        "export-sdk",
        "export-sdk — a relocated, sourceable SDK tree",
        "cmd-export-sdk.md"
    ),
    topic!(
        "sbom",
        "sbom — the signed manifest as a bill of materials",
        "cmd-sbom.md"
    ),
    topic!(
        "status",
        "status — support window, yanks, known problems",
        "cmd-status.md"
    ),
    topic!(
        "support-horizon",
        "support-horizon — derive a layer's support window from its channel (CI)",
        "cmd-support-horizon.md"
    ),
    topic!(
        "sign-attestation",
        "sign-attestation — bind an attestation to a layer (CI)",
        "cmd-sign-attestation.md"
    ),
    topic!(
        "check-attestation",
        "check-attestation — does this attestation belong here?",
        "cmd-check-attestation.md"
    ),
    topic!(
        "sign-status",
        "sign-status — sign a line-status document (CI)",
        "cmd-sign-status.md"
    ),
    topic!(
        "attach-status",
        "attach-status — attach a baseline status (CI)",
        "cmd-attach-status.md"
    ),
    topic!(
        "sign-index",
        "sign-index — sign a line index (CI)",
        "cmd-sign-index.md"
    ),
    topic!(
        "sign-delegation",
        "sign-delegation — sign a realm's key-role delegation (offline)",
        "cmd-sign-delegation.md"
    ),
    topic!(
        "attach-index",
        "attach-index — publish the signed line index (CI)",
        "cmd-attach-index.md"
    ),
    topic!("shim", "shim — PATH dispatchers", "cmd-shim.md"),
    topic!("env", "env — shell setup", "cmd-env.md"),
    topic!(
        "completions",
        "completions — shell completion scripts",
        "cmd-completions.md"
    ),
    topic!(
        "sign-sums",
        "sign-sums — sign release sums (CI)",
        "cmd-sign-sums.md"
    ),
    topic!(
        "self-update",
        "self-update — update the updater",
        "cmd-self-update.md"
    ),
    topic!(
        "self-verify",
        "self-verify — verify a release file",
        "cmd-self-verify.md"
    ),
    topic!(
        "consumer-api",
        "consumer-api — asking varve from Rust instead of from a shell",
        "concept-consumer-api.md"
    ),
    topic!(
        "diff",
        "diff — what changing to another layer would change",
        "cmd-diff.md"
    ),
    topic!("docs", "docs — this documentation", "cmd-docs.md"),
    topic!(
        "record-toolchain",
        "record-toolchain — write down which binaries this build uses",
        "cmd-record-toolchain.md"
    ),
    topic!(
        "compare-toolchains",
        "compare-toolchains — do several projects build with one toolchain?",
        "cmd-compare-toolchains.md"
    ),
    topic!(
        "outdated",
        "outdated — is there a newer layer for this line?",
        "cmd-outdated.md"
    ),
    Topic {
        slug: "inspect",
        title: "inspect — what is actually in this layer",
        body: INSPECT_TOPIC,
        file: None,
    },
];

/// Every topic: the embedded files, plus the ones generated from the binary's
/// own tables.
///
/// `exit-codes` is generated (see [`crate::exit::render_topic`]). A hand-written
/// markdown table of exit codes is precisely the artefact that goes stale the
/// first time a code is added and that nothing notices — and "a documented
/// table nothing verifies" is the failure mode REQ-CIGATE-001 exists to close.
pub fn topics() -> &'static [Topic] {
    static ALL: std::sync::LazyLock<Vec<Topic>> = std::sync::LazyLock::new(|| {
        let mut all = EMBEDDED_TOPICS.to_vec();
        all.push(Topic {
            slug: "exit-codes",
            title: "Exit codes — the contract a pipeline gates on",
            // Leaked once, at first use, for the life of the process: a topic
            // body is `&'static str` because every other one is compiled in.
            body: Box::leak(crate::exit::render_topic().into_boxed_str()),
            file: None,
        });
        all
    });
    &ALL
}

pub fn find(slug: &str) -> Option<&'static Topic> {
    topics().iter().find(|t| t.slug == slug)
}

/// Topics that must exist because a user cannot do the job without them. The
/// per-subcommand check cannot see these: a FILE is not a subcommand, a TASK is
/// not a subcommand, and an environment variable is not a subcommand — which is
/// why the gate reported green through two audits that found the docs unusable
/// for exactly those things (REQ-DOCS-003).
pub const REQUIRED_TOPICS: &[&str] = &[
    // REQ-LAYERDIFF-001 / DD-032. The delta JSON exists to be gated on;
    // a diff documented without the gate that consumes it teaches nothing.
    "diff",
    // Step 0. Until v0.26.0 the docs began at `varve install` — which needs a
    // varve you do not have. A tool for verified distribution that has no
    // documented verified way to obtain ITSELF is the hole this closes
    // (REQ-BOOTSTRAP-001).
    "bootstrap",
    "getting-started",
    "config-reference",
    "environment",
    "own-realm",
    "composition",
    "threat-model",
    "deploy",
    "signing-keys",
    // A ten-persona audit graded the hostile tester's path BLOCKED: a store
    // that fails to read has no documented way out, and the fix every command
    // suggested was one they had already been refused.
    "recovery",
    // Five of ten personas hit the same hole from three directions: no way to
    // learn a layer name, an [[include]] digest, or what a signed line-index
    // says (varve#59). The answer that exists — install it, then `varve list`
    // — was stated nowhere.
    "discovery",
    // Seven subcommands are tagged (CI) and nothing composed them into an
    // order; both CI personas ranked this the #1 gap. The ordering constraints
    // are load-bearing (deposit first, never re-deposit after attaching,
    // attestation needs an installed layer) and there was no key-into-CI story
    // at all (varve#56).
    "ci",
    // REQ-CIGATE-001. `varve docs --grep "exit code"` returned NOTHING across
    // all fifty topics, so the consumer CI gate that three topics tell a reader
    // to write had no contract to be written against — and two personas of a
    // ten-persona audit independently failed to write it.
    "exit-codes",
    // REQ-INSPECT-001. No topic said what a layer holds, so a build engineer
    // chose an export adapter by running all four and reading which errored.
    "inspect",
    // REQ-CUSTODY-001 clause 1. varve has no rotation and no revocation, so the
    // ceremony that produces a realm root IS that key's security — and
    // `signing-keys` said "generated in a ceremony, not on a build machine" and
    // stopped there. The topic file shipped registered by nothing at all.
    "root-ceremony",
];

/// Topics a user must ACT on, which therefore have to show a literal example
/// rather than describe one. A topic can exist and teach nothing: eight topic
/// files were under 30 words when this was written, and personas recovered the
/// file formats from serde errors instead.
pub const TOPICS_NEEDING_EXAMPLES: &[&str] = &[
    // REQ-LAYERDIFF-001 / DD-032. The delta JSON exists to be gated on;
    // a diff documented without the gate that consumes it teaches nothing.
    "diff",
    // The bootstrap is nothing BUT commands: describing "verify the script
    // before running it" without the literal transcript leaves the reader with
    // the piped one-liner, which is the form this topic exists to demote.
    "bootstrap",
    "recovery",
    "environment",
    "composition",
    // NOT threat-model. REQ-DOCS-002 says each new topic carries a literal
    // example, and for five of the six that is right. threat-model is a list
    // of LIMITS — "verify does not seal the directory" has no copy-pasteable
    // form, and a fence added to satisfy a counter would be exactly the
    // box-ticking this gate exists to stop. It is covered instead by
    // `the_two_flagship_topics_teach_their_feature_not_just_its_name`, which
    // asserts the specific limits a reader who cannot reach SECURITY.md needs.
    "getting-started",
    "config-reference",
    "own-realm",
    "deploy",
    "deposit",
    "realms",
    "pins",
    "air-gap",
    // REQ-VSIX-001 clause 5. The topic's whole job is a worked example: the
    // spec stanza that deposits an extension and the exact `code
    // --install-extension` line, because the file NAME is what `code`
    // dispatches on. A prose description of that teaches nothing.
    "export-vsix",
    // REQ-SDK-001 clause 3 + REQ-EXPORTDECL-001 clauses 4-5. Every fact this
    // topic carries is one a reader is REJECTED for not knowing: an `sdk`
    // deposited without `sdk-prefix` is refused, a destination longer than the
    // build prefix is refused, and an undeclared sourced SDK makes `verify`
    // report a hijack. Prose about any of those teaches nothing.
    "export-sdk",
    // REQ-ZMODEXPORT-001. Every fact here is one a reader is REFUSED for not
    // knowing — a tree with no `zephyr/module.yml`, pip without an exact
    // `allow-pip`, a `depends` the export does not carry — and the script is
    // used by copying its `-C` line.
    "export-zephyr-modules",
    // Both audit-demanded workflow topics are command sequences; prose-only
    // versions would be the stub form this gate exists to refuse.
    "discovery",
    "ci",
    // The three one-sentence stubs the audit called out beside a complete
    // sign-index next door. Once brought up to standard, they must not be
    // re-stubbable.
    "sign-status",
    "attach-status",
    "sign-sums",
    // REQ-KEYROLES-001: the root's one act, a document to be copied.
    "sign-delegation",
    // REQ-CIGATE-001 / REQ-INSPECT-001. Both topics exist to be COPIED — a
    // pipeline snippet and an invocation. Prose versions teach nothing.
    "exit-codes",
    "inspect",
    // REQ-CUSTODY-001. A ceremony described without its literal commands is a
    // page an operator cannot follow at the one moment they cannot improvise.
    "root-ceremony",
];

/// Required topics that are missing entirely.
pub fn missing_required_topics() -> Vec<&'static str> {
    missing_required_topics_in(topics())
}

/// The gate, over an arbitrary topic set. Split out so a test can hand it a
/// set it KNOWS is broken: a gate whose test only ever asserts an empty result
/// cannot tell "nothing is wrong" from "I stopped looking", which is the
/// vacuous-gate shape an independent review found by neutering both functions
/// to `return Vec::new()` and watching the whole suite stay green.
pub fn missing_required_topics_in(topics: &[Topic]) -> Vec<&'static str> {
    REQUIRED_TOPICS
        .iter()
        .copied()
        .filter(|slug| !topics.iter().any(|t| t.slug == *slug))
        .collect()
}

/// Topics that must show a worked example and do not.
pub fn topics_without_examples() -> Vec<&'static str> {
    topics_without_examples_in(topics())
}

/// A fenced block is the proxy for "you can copy this and it works" — so an
/// EMPTY fence must not satisfy it. A review stubbed four topics to a title
/// plus ```` ```sh ```` with nothing inside and the gate printed
/// "9 topic(s) carry a worked example", exit 0.
pub fn topics_without_examples_in(topics: &[Topic]) -> Vec<&'static str> {
    TOPICS_NEEDING_EXAMPLES
        .iter()
        .copied()
        .filter(|slug| match topics.iter().find(|t| t.slug == *slug) {
            Some(t) => !has_a_non_empty_fence(t.body),
            // Absence is reported by `missing_required_topics`; not double-counted.
            None => false,
        })
        .collect()
}

/// True when the body holds a fenced block with at least one non-blank line
/// of content in it.
fn has_a_non_empty_fence(body: &str) -> bool {
    let mut inside = false;
    for line in body.lines() {
        if line.starts_with("```") {
            inside = !inside;
            continue;
        }
        if inside && !line.trim().is_empty() {
            return true;
        }
    }
    false
}

/// Command names (clap subcommands) that have NO topic — the coverage gap.
pub fn coverage_gaps(cmd: &clap::Command) -> Vec<String> {
    cmd.get_subcommands()
        .map(|c| c.get_name().to_string())
        .filter(|name| find(name).is_none())
        .collect()
}

/// Render the topic list (slug + title).
pub fn render_list() -> String {
    let mut out = String::from("varve docs — topics (varve docs <topic>):\n\n");
    for t in topics() {
        out.push_str(&format!("  {:<22} {}\n", t.slug, t.title));
    }
    out
}

/// Machine-readable JSON, modelled on `rivet docs --format json` so the docs
/// can be queried by tooling, not just read. `None` → the topic list (slug +
/// title per entry, no bodies); `Some(slug)` → that one topic with its full
/// body (an empty `{}` if the slug is unknown, mirroring the human path).
pub fn render_json(slug: Option<&str>) -> String {
    match slug {
        None => {
            let list: Vec<_> = topics()
                .iter()
                .map(|t| serde_json::json!({"slug": t.slug, "title": t.title}))
                .collect();
            serde_json::to_string_pretty(&list).expect("topic list serialises")
        }
        Some(s) => match find(s) {
            // `file` names the source under `crates/varve/docs/` — which is
            // what a contributor asks next, and null for a topic generated from
            // one of the binary's own tables (there is no file to edit; edit
            // the table).
            Some(t) => serde_json::to_string_pretty(&serde_json::json!({
                "slug": t.slug, "title": t.title, "file": t.file, "body": t.body,
            }))
            .expect("topic serialises"),
            None => "{}".to_string(),
        },
    }
}

/// grep across every topic's SLUG, TITLE and body; returns (slug, hit line).
///
/// This doc comment said "bodies + titles" while the code searched bodies only
/// (REQ-CIGATE-001 clause 5). The consequence was not cosmetic: the string a
/// reader is most likely to type is the title they just read in `varve docs`,
/// and it matched nothing.
///
/// A title hit is prefixed `title:` and a slug hit `topic:`, so a caller can
/// tell "this topic is ABOUT x" from "x is mentioned once in passing" — the
/// difference between a search and a gate. There is no separate summary field
/// to search: a topic is (slug, title, body), and all three are covered.
pub fn grep(query: &str) -> Vec<(&'static str, String)> {
    let q = query.to_lowercase();
    let mut hits = Vec::new();
    for t in topics() {
        if t.slug.to_lowercase().contains(&q) {
            hits.push((t.slug, format!("topic: {}", t.slug)));
        }
        if t.title.to_lowercase().contains(&q) {
            hits.push((t.slug, format!("title: {}", t.title)));
        }
        for line in t.body.lines() {
            if line.to_lowercase().contains(&q) {
                hits.push((t.slug, line.trim().to_string()));
            }
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    // rivet: verifies REQ-DOCS-001
    #[test]
    fn every_cli_subcommand_has_a_documented_topic() {
        use clap::CommandFactory;
        let cmd = crate::Cli::command();
        let gaps = coverage_gaps(&cmd);
        assert!(
            gaps.is_empty(),
            "these subcommands have no `varve docs` topic (REQ-DOCS-001): {gaps:?}"
        );
    }

    /// Every fenced block in the docs, with the topic it came from.
    fn fenced_blocks(slug: &str) -> Vec<(String, String)> {
        let body = topics()
            .iter()
            .find(|t| t.slug == slug)
            .unwrap_or_else(|| panic!("topic '{slug}' must exist"))
            .body;
        let mut out = Vec::new();
        let mut lang: Option<String> = None;
        let mut buf = String::new();
        for line in body.lines() {
            match (&lang, line.strip_prefix("```")) {
                (None, Some(l)) => lang = Some(l.trim().to_string()),
                (Some(l), Some(_)) => {
                    out.push((l.clone(), std::mem::take(&mut buf)));
                    lang = None;
                }
                (Some(_), None) => {
                    buf.push_str(line);
                    buf.push('\n');
                }
                (None, None) => {}
            }
        }
        out
    }

    // rivet: verifies REQ-DOCS-003
    #[test]
    fn the_gate_detects_a_broken_topic_set_not_merely_a_healthy_one() {
        // Both gate functions assert EMPTINESS over the real topic set, so
        // neutering them to `return Vec::new()` left the entire workspace
        // green — a review proved it. A gate that cannot fail is not a gate.
        // These hand it sets it must reject.
        const EMPTY: &[Topic] = &[];
        let missing = missing_required_topics_in(EMPTY);
        assert_eq!(
            missing.len(),
            REQUIRED_TOPICS.len(),
            "with no topics at all, every required topic must be reported missing"
        );

        // A topic that exists and teaches nothing: a title plus an EMPTY
        // fence, which is exactly what the reviewer used to get exit 0.
        const STUBBED: &[Topic] = &[Topic {
            slug: "getting-started",
            title: "Getting started",
            body: "# Getting started\n\nRead the other topics.\n\n```sh\n```\n",
            file: None,
        }];
        assert!(
            topics_without_examples_in(STUBBED).contains(&"getting-started"),
            "an empty fence is not a worked example"
        );

        // …and a real one is accepted, so the check is not simply always-fail.
        const REAL: &[Topic] = &[Topic {
            slug: "getting-started",
            title: "Getting started",
            body: "# Getting started\n\n```sh\nvarve install\n```\n",
            file: None,
        }];
        assert!(
            !topics_without_examples_in(REAL).contains(&"getting-started"),
            "a fence with a command in it IS a worked example"
        );
    }

    // rivet: verifies REQ-DOCS-002
    #[test]
    fn the_two_flagship_topics_teach_their_feature_not_just_its_name() {
        // `composition` and `threat-model` had NO content assertion anywhere in
        // the workspace: reduced to a title plus a line of filler with no code
        // fence at all, every gate stayed green. They are two of the three
        // flagship features the requirement says shipped with no entry point.
        let composition = topics()
            .iter()
            .find(|t| t.slug == "composition")
            .unwrap()
            .body;
        for needle in [
            "[[include]]",        // how you produce one
            "varve install",      // how you install one, in order
            "cycle",              // the rules that make it safe
            "realm's trust root", // the property that makes composing safe at all
        ] {
            assert!(
                composition.contains(needle),
                "the composition topic must teach `{needle}`"
            );
        }

        let threat = topics()
            .iter()
            .find(|t| t.slug == "threat-model")
            .unwrap()
            .body;
        // The topic's whole purpose is the LIMITS. A version that lists only
        // what verification proves is worse than none, so assert the negatives.
        for needle in [
            "does not seal the directory",
            "do not re-verify",
            "No transparency log",
            "No key rotation",
            "signer equivocation",
        ] {
            assert!(
                threat.contains(needle),
                "the threat-model topic must state the limit `{needle}` — a reader \
                 who cannot reach SECURITY.md has only this"
            );
        }
    }

    fn body(slug: &str) -> &'static str {
        topics()
            .iter()
            .find(|t| t.slug == slug)
            .unwrap_or_else(|| panic!("topic {slug} must exist"))
            .body
    }

    // rivet: verifies REQ-DOCS-002
    #[test]
    fn the_topics_state_the_limits_a_ten_persona_audit_found_them_denying() {
        // varve#78. Each of these was a documented claim that the binary
        // contradicts. The claim is cheap to reintroduce and expensive to
        // catch by review, so each correction is pinned by the phrase that
        // carries it — a doc that says the true thing passes, and the false
        // predecessor cannot come back quietly.

        // THE one a security reviewer's mental model rests on: a planted file
        // is not inert. `run`, `which` and `shim install` all take it, because
        // dispatch enumerates the DIRECTORY and the signature covers only what
        // the manifest names.
        let threat = body("threat-model");
        for needle in [
            "unnamed files ARE dispatched",
            "enumerates the **directory**",
            "varve shim install",
            "equivalent to code execution",
        ] {
            assert!(
                threat.contains(needle),
                "the threat-model topic must say `{needle}` — the previous text \
                 read as though a planted file were inert, and it is dispatched"
            );
        }

        // An `[[include]]` with no `realm` is not "optional": it installs
        // clean and then accuses a correctly-signed layer of a bad signature.
        for slug in ["layers", "config-reference"] {
            let t = body(slug);
            assert!(
                t.contains("required in practice"),
                "{slug} must not present `[[include]].realm` as merely optional"
            );
            assert!(
                t.contains("re-deposit") || t.contains("re-depositing"),
                "{slug} must say the include annotation is inside the SIGNED \
                 payload, so it cannot be added afterwards"
            );
        }

        // DERIVED from the enum, not restated. The list used to be seven
        // literals here, so a kind could reach the parser and never reach
        // the reference — which is how `toolchain` was added with this test
        // still passing. `layer` is excluded: it is a composition EDGE, not
        // something a `[[tool]]` entry declares.
        // Read the LINE that enumerates kinds, not the whole document. A
        // substring search over the topic passes vacuously: `toolchain`
        // matched the `[toolchain]` pin section and a path spelled
        // `toolchains/poky` long before it was a payload kind, so this test
        // reported a kind as documented when it was not mentioned once.
        let cfg = body("config-reference");
        let kinds_line = cfg
            .lines()
            .find(|l| l.contains("kind") && l.contains("| crate |"))
            .unwrap_or_else(|| {
                panic!("config-reference no longer has a line enumerating payload kinds")
            });
        for kind in varve_core::kind::PayloadKind::ALL
            .iter()
            .filter(|k| **k != varve_core::kind::PayloadKind::Layer)
            .map(|k| k.as_str())
        {
            assert!(
                kinds_line.contains(kind),
                "config-reference's kind list does not name `{kind}`: {kinds_line}"
            );
        }

        // `varve list` labels by trust-root FINGERPRINT; a realm name appears
        // only when a realms file in scope maps it back.
        let env = body("environment");
        assert!(
            env.contains("fingerprint") && env.contains("varve-realms.toml"),
            "environment must say `list` labels by fingerprint, not by realm"
        );
        // The variable that appeared in no topic at all.
        for needle in ["VARVE_REGISTRY_AUTH", "VARVE_UPDATE_API", "VARVE_ROOT"] {
            assert!(env.contains(needle), "environment must document {needle}");
        }

        // The claim I wrote after testing only the happy path: re-installing
        // does NOT repair a layer once its line's counter has moved past it.
        let rec = body("recovery");
        for needle in [
            "does not work",
            "rollback refused",
            "Deleting the layer directory does not help",
            "verify --all",
        ] {
            assert!(
                rec.contains(needle),
                "recovery must state `{needle}` — repair-in-place holds only \
                 while no higher counter in the line has been installed"
            );
        }

        // varve#80. An archive carries ONE platform, because `archive` can only
        // export what this machine installed. An operator carrying a USB stick
        // to a mixed site has to read that before they travel, not discover it
        // on the far side of the gap — so both topics must say it.
        for slug in ["archive", "air-gap"] {
            let t = body(slug);
            assert!(
                t.contains("one platform") || t.contains("ONE platform"),
                "{slug} must say an archive carries one platform's payloads"
            );
            assert!(
                t.contains("one archive per platform"),
                "{slug} must say a mixed site needs one archive per platform — \
                 varve cannot produce a cross-platform archive offline"
            );
        }
    }

    // rivet: verifies REQ-DOCS-002
    #[test]
    fn the_boundary_sections_the_second_audit_demanded_cannot_quietly_vanish() {
        // The 2026-08 ten-persona audit's verdict: "The scope is adequate;
        // the boundaries are not. Every serious finding is a boundary." Each
        // needle below is a boundary statement verified against the binary
        // before it was written — and boundary statements are the most
        // deletable part of a page, so they are the part that gets a gate.
        let cases: &[(&str, &[&str])] = &[
            (
                // What composition does NOT carry (all three confirmed by
                // running the binary): archive carries one layer of the
                // graph; sbom omits composed tools; which/run attribute a
                // composed tool to the composing layer.
                "composition",
                &[
                    "What composition does not carry",
                    "one archive per layer of the graph",
                    "omits composed tools",
                    "COMPOSING layer",
                    "VARVE_LAYER",
                ],
            ),
            (
                // The archive contents contract — the two undocumented rows:
                // the line-status baseline crosses, the signed line-index
                // does not.
                "archive",
                &[
                    "What an archive carries",
                    "line-status",
                    "line-index",
                    "varve attach-index",
                    "high-water marks",
                ],
            ),
            (
                // A facility with NO connected machine has an entry point:
                // deposit writes the same oci-layout install --from consumes.
                "air-gap",
                &[
                    "born inside the gap",
                    "entire producer path is offline",
                    "placeholder registry",
                ],
            ),
            (
                // varve#59, three directions of one hole — including the
                // stated-nowhere answer (install it, then `varve list`) and
                // the honest "not possible today" list.
                "discovery",
                &[
                    "install the upstream layer, then read `varve list`",
                    "no varve command that reads a line-index back",
                    "base64 -d",
                    "Not possible today",
                    "No `varve search`",
                ],
            ),
            (
                // varve#56: the ordering constraints discovered only by
                // experiment, and the key-into-CI story. `/dev/stdin` and
                // process substitution were verified against the binary.
                "ci",
                &[
                    "Never re-run `deposit`",
                    // v0.28.0 changed the BEHAVIOUR this needle pinned:
                    // re-depositing over referrers is now refused, not
                    // silently destructive (REQ-NODESTROY-001). The boundary
                    // still has to be stated — the topic must say what varve
                    // does now, not what it used to do — so the needle tracks
                    // the new truth rather than being deleted. A gate that
                    // pins a sentence has to move when the sentence stops
                    // being true, or it starts protecting a falsehood.
                    "varve REFUSES that (exit 1)",
                    "must be INSTALLED",
                    "no trust root configured",
                    "/dev/stdin",
                    "process substitution",
                    "rotation and no revocation",
                ],
            ),
            (
                // The three former one-sentence stubs: each now states what
                // the command refuses and points at its schema or consumer.
                "sign-status",
                &["config-reference", "refuses", "signs fine and then fires"],
            ),
            (
                "attach-status",
                &["counter regression", "idempotent", "not the raw"],
            ),
            ("sign-sums", &["self-verify", "FILE NAME", "sha256sum"]),
        ];
        for (slug, needles) in cases {
            let text = body(slug);
            for needle in *needles {
                assert!(
                    text.contains(needle),
                    "topic '{slug}' must state `{needle}` — a boundary the audit found \
                     the docs denying, verified against the binary before writing"
                );
            }
        }
        // A composing consumer needs TWO realm tables in ONE file ("not
        // merged, nearest wins" makes separate files a trap) — varve#57. The
        // example must actually show two.
        let realms = body("realms");
        assert!(
            realms.matches("[realm.").count() >= 2,
            "the realms topic must show two [realm.*] tables in one file (varve#57)"
        );
    }

    // rivet: verifies REQ-DOCS-003
    #[test]
    fn every_documented_command_is_a_real_command() {
        // The parse gate classified only toml/json, so all 19 `sh` blocks were
        // unchecked — a review demonstrated it by adding
        // `varve frobnicate --nonexistent-flag` to a topic and watching every
        // gate stay green. A shell transcript is the form users copy MOST.
        use clap::CommandFactory;
        let cmd = crate::Cli::command();
        let known: Vec<String> = cmd
            .get_subcommands()
            .map(|s| s.get_name().to_string())
            .collect();
        let mut checked = 0;
        for topic in topics().iter() {
            for (lang, block) in fenced_blocks(topic.slug) {
                if lang != "sh" && lang != "bash" && lang != "console" {
                    continue;
                }
                for line in block.lines() {
                    // The invocation may be mid-line (`$ varve x`, `then varve y`),
                    // but must be a whole word.
                    let mut words = line.split_whitespace().peekable();
                    while let Some(w) = words.next() {
                        if w != "varve" {
                            continue;
                        }
                        // The next word is the subcommand unless it is a flag
                        // (`varve --help`) or the line is prose about `varve`.
                        let Some(next) = words.peek() else { continue };
                        let sub = next.trim_matches(|c: char| {
                            !c.is_ascii_alphanumeric() && c != '-' && c != '_'
                        });
                        if sub.is_empty() || sub.starts_with('-') {
                            continue;
                        }
                        assert!(
                            known.iter().any(|k| k == sub),
                            "topic '{}' documents `varve {sub}`, which is not a \
                             subcommand — known: {known:?}",
                            topic.slug
                        );
                        checked += 1;
                    }
                }
            }
        }
        assert!(
            checked >= 20,
            "only {checked} documented invocation(s) were checked; the shell \
             transcripts are the form users copy most"
        );
    }

    // rivet: verifies REQ-BOOTSTRAP-001
    #[test]
    fn the_bootstrap_topic_states_what_the_first_hop_cannot_prove() {
        // Clause 8 shipped as prose with no mechanical check, which is exactly
        // the shape that let requirement text outrun code four releases
        // running. The honest limits are the most deletable part of a page
        // whose other job is to make installing easy, so they are the part
        // that needs a gate.
        let body = topics()
            .iter()
            .find(|t| t.slug == "bootstrap")
            .unwrap()
            .body;
        for needle in [
            // The limit itself, named.
            "trust on first use",
            // …and specifically that a signature does not vouch for the signer.
            "not tell you the repository was not compromised",
            // What the first hop DOES buy, or a reader concludes it is useless.
            "self-update",
            // The refuse-rather-than-degrade stance, which is the reason the
            // script has no --skip-verify and must not grow one.
            "refuses rather than degrades",
        ] {
            assert!(
                body.contains(needle),
                "the bootstrap topic must state `{needle}` — a page that teaches \
                 people to install a verification tool must say what its own \
                 first hop does not prove (REQ-BOOTSTRAP-001 clause 8)"
            );
        }
    }

    /// CLAUSE 3: every SHIPPED BINARY has a documentation gate, not a named
    /// one.
    ///
    /// varve's gate was real, worked, and covered one of two binaries.
    /// varve-producer shipped nine subcommands and zero topics while being the
    /// program other repositories' CI actually runs. Naming the second binary
    /// here would repeat the mistake one binary later, so this enumerates them.
    ///
    /// A binary crate is one with `src/main.rs`. Its gate is a `src/docs.rs`
    /// carrying a `coverage_gaps` enumerated from its own CLI — the same shape
    /// this file uses.
    // rivet: verifies REQ-PRODUCERDOCS-001
    #[test]
    fn every_shipped_binary_has_a_documentation_gate() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("crates/varve is two levels below the repo root")
            .to_path_buf();

        let mut binaries = Vec::new();
        for e in std::fs::read_dir(root.join("crates"))
            .expect("crates/")
            .flatten()
        {
            let src = e.path().join("src");
            if src.join("main.rs").is_file() {
                binaries.push(e.path());
            }
        }
        assert!(
            binaries.len() >= 2,
            "expected at least varve and varve-producer, found {}",
            binaries.len()
        );

        let mut ungated = Vec::new();
        for b in &binaries {
            let docs = b.join("src/docs.rs");
            let has_gate = std::fs::read_to_string(&docs)
                .map(|t| t.contains("fn coverage_gaps"))
                .unwrap_or(false);
            if !has_gate {
                ungated.push(b.file_name().unwrap().to_string_lossy().to_string());
            }
        }
        assert!(
            ungated.is_empty(),
            "these shipped binaries have no documentation gate: {ungated:?}\n\
             Each needs a src/docs.rs with a `coverage_gaps` enumerated from its own \
             CLI. Documenting a binary inside ANOTHER binary's docs does not count: a \
             CI job holding one may not hold the other."
        );
    }

    // rivet: verifies REQ-DOCS-002
    #[test]
    fn a_topic_showing_the_published_realm_shows_the_published_key() {
        // The worst outcome an example can have is not "rejected" — it is
        // "accepted and WRONG". An independent review found this topic
        // teaching a fabricated 64-hex value LABELLED as the published
        // rolling.pub, in the topic whose first line says "Every file here is
        // literal — copy it". A user who copied it got
        //   error: manifest signature verification failed: … No valid signatures
        // The elided `83a699…` that a previous gate caught was fixed by padding
        // the placeholder until the PARSER accepted it, which is how a shape
        // check certifies a false fact. The published key is a fact, so this
        // test compares against the file the release actually ships.
        let published = include_str!("../../../trust-roots/rolling.pub").trim();
        assert_eq!(published.len(), 64, "the shipped root must be 64 hex chars");
        for topic in topics().iter() {
            for (lang, block) in fenced_blocks(topic.slug) {
                if lang != "toml" || !block.contains("[realm.pulseengine]") {
                    continue;
                }
                for line in block.lines() {
                    let l = line.trim_start();
                    // Only an INLINE key, not `trust-root-file`, and not a
                    // commented-out alternative.
                    if !l.starts_with("trust-root ") && !l.starts_with("trust-root=") {
                        continue;
                    }
                    let value = l.split('"').nth(1).unwrap_or("");
                    assert_eq!(
                        value, published,
                        "topic '{}' shows a trust-root for realm 'pulseengine' that is NOT \
                         the published rolling.pub — a user who copies it gets \
                         'No valid signatures'",
                        topic.slug
                    );
                }
            }
        }
    }

    // rivet: verifies REQ-DOCS-004
    #[test]
    fn the_adapter_topic_names_every_adapter_and_what_selects_it() {
        // "The kind selects which export adapter applies" was false in both
        // directions: export-bazel ignores kind and keys on platform plus
        // [tool.source], while three adapters share kind = "crate". A build
        // engineer whose whole brief is choosing an adapter was misdirected by
        // the one topic that addresses it.
        let body = topics()
            .iter()
            .find(|t| t.slug == "payload-kinds")
            .unwrap()
            .body;
        assert!(
            !body.contains("The kind selects which export adapter applies"),
            "the refuted claim must not come back"
        );
        for adapter in [
            "export-cargo",
            "export-crates-vendor",
            "export-bazel-distdir",
            "export-bazel",
        ] {
            assert!(body.contains(adapter), "the table must name `{adapter}`");
        }
        // …and the two annotations that actually select export-bazel, which
        // appeared in no topic and no --help.
        assert!(
            body.contains("[tool.source]") && body.contains("platform"),
            "the topic must name what selects export-bazel, not just its name"
        );
    }

    // rivet: verifies REQ-DOCS-004
    #[test]
    fn the_recovery_topic_states_what_repairs_and_what_is_refused() {
        // The hostile tester's path was BLOCKED: a store that fails to read had
        // no documented way out, and they believed anti-rollback refused the
        // repair. Running it proves an EQUAL counter is not a regression, so
        // re-installing repairs in place; the refused case is going BACKWARDS.
        let body = topics().iter().find(|t| t.slug == "recovery").unwrap().body;
        assert!(
            body.contains("varve install --from"),
            "the repair must be a command, not a description"
        );
        assert!(
            body.contains("equal") || body.contains("**equal**"),
            "it must say WHY re-installing is allowed — an equal counter is no \
             regression — or a reader stops at the rollback error"
        );
        assert!(
            body.contains("high-water-marks.json"),
            "deliberate rollback means editing local state; name the file"
        );
        assert!(
            body.contains("no `uninstall`") || body.contains("no `uninstall`, `repair`"),
            "a missing command must be stated as missing, not left to be searched for"
        );
    }

    // rivet: verifies REQ-DEPLOY-001
    #[test]
    fn nothing_shipped_claims_varve_publishes() {
        // The requirement exists to RETRACT a claim. An independent review
        // found `varve deposit  # (CI) assemble, sign and publish a layer` at
        // README.md:100 — unchanged since before the requirement was written,
        // and cited twice in its own text. The --help was fixed and the
        // most-read surface was not, so the clause was factually unmet while
        // marked verified.
        let readme = include_str!("../../../README.md");
        for (surface, text) in [
            ("README.md", readme),
            (
                "the deposit topic",
                topics().iter().find(|t| t.slug == "deposit").unwrap().body,
            ),
            (
                "the deploy topic",
                topics().iter().find(|t| t.slug == "deploy").unwrap().body,
            ),
        ] {
            for line in text.lines() {
                let l = line.to_lowercase();
                // "does NOT publish" and "to publish it, see …" are the point;
                // "deposit … publishes" is the retracted claim.
                // The retracted claim is deposit ACTING as a publisher. Prose
                // that says it does not publish, or points at how to publish,
                // is the fix and must not trip the gate.
                for claim in [
                    "and publish a layer",
                    "sign and publish",
                    "deposit publishes",
                    "deposit will publish",
                ] {
                    assert!(
                        !l.contains(claim),
                        "{surface} still says deposit publishes — varve runs no server \
                         and pushes nothing (REQ-DEPLOY-001): {line}"
                    );
                }
            }
        }
    }

    // rivet: verifies REQ-DEPLOY-001
    #[test]
    fn the_deploy_topic_carries_a_sequence_a_producer_can_actually_run() {
        // An independent review replaced this topic with a three-line stub
        // holding one empty ```sh fence, and BOTH gates stayed green: `docs
        // check --coverage --strict` printed OK and the workspace suite passed.
        // The recorded evidence was three shell greps that no CI job runs.
        let body = topics().iter().find(|t| t.slug == "deploy").unwrap().body;
        // The push itself.
        for needle in ["oras blob push", "oras manifest push"] {
            assert!(body.contains(needle), "the push must show `{needle}`");
        }
        // …with the part that makes the upload CONSUMABLE. A manifest without
        // the role annotations uploads fine and no consumer can read it.
        for role in ["\"envelope\"", "\"payload\"", "\"line-status\""] {
            assert!(
                body.contains(role),
                "the artifact manifest must annotate the {role} role, or every \
                 consumer fails to read what was pushed"
            );
        }
        // No unexecutable placeholder standing in for the one line that matters.
        assert!(
            !body.contains("<your artifact manifest>"),
            "a producer cannot execute a placeholder"
        );
        // What a consumer needs, the first-time bootstrap, and the air-gapped
        // alternative — the remaining three clauses.
        for (clause, needle) in [
            ("the realm registry field", "registry"),
            ("the trust root", "trust-root"),
            (
                "first-time bootstrap",
                "varve cannot verify the first realms file",
            ),
            ("the air-gapped alternative", "varve archive"),
        ] {
            assert!(
                body.contains(needle),
                "the deploy topic must cover {clause} (REQ-DEPLOY-001)"
            );
        }
    }

    // rivet: verifies REQ-DOCS-003
    #[test]
    fn every_documented_file_example_parses_with_the_real_parser() {
        // A gate that checks an example EXISTS is the same mistake as a gate
        // that checks a topic exists: `known-problems` shipped documented as an
        // array of strings while the parser wanted an array of structs, so the
        // one file the docs taught was the one file varve rejected — and the
        // reader had nothing to recover with. These run the SHIPPING parsers.
        let tmp_guard = tempfile::tempdir().unwrap();
        let tmp = tmp_guard.path().to_path_buf();
        let mut checked = 0;

        // Every topic, not just config-reference: the elided `sha256:83a699…`
        // and `trust-root = "83a699…"` that this gate first caught were copied
        // across five topics, and a user pastes whichever one they read.
        let blocks: Vec<(String, String)> = topics()
            .iter()
            .flat_map(|t| fenced_blocks(t.slug))
            .collect();
        let mut unclassified: Vec<String> = Vec::new();
        for (lang, block) in blocks {
            // Whether a block reached a parser is read from the MATCH BELOW,
            // by whether it incremented `checked` — not from a second list of
            // markers kept beside it. That list was the shape this repo keeps
            // finding: two places deciding one thing. It already lacked
            // `[registry.`, so a documented wkg stanza was reported
            // unclassified while the arm that checks it ran.
            //
            // Only `toml` needs the guard. Every `json` block reaches a parser
            // by construction — the typed arms first, then a catch-all that at
            // minimum requires valid json.
            let before = checked;
            match lang.as_str() {
                // `[toolchain]`, NOT `manifest-version`: a review appended a
                // varve.toml example MISSING manifest-version — the exact
                // defect REQ-DOCS-002 exists to fix — and the old arm skipped
                // it precisely because the field was absent. The classifier
                // must key on what makes a block A PIN, not on the field being
                // tested.
                "toml" if block.contains("[toolchain]") => {
                    varve_core::pin::Pin::parse(&block, "docs")
                        .expect("the documented varve.toml must parse as a pin");
                    checked += 1;
                }
                // The USER-level config (REQ-PASSTHROUGH-001): `[shim]` is a
                // table only that file has, and the real parser refuses
                // unknown keys, so a misspelt example fails here.
                "toml" if block.contains("[shim]") => {
                    let allow = varve_core::shimfallback::parse_config(&block)
                        .expect("the documented user config must parse");
                    assert_ne!(
                        allow,
                        varve_core::shimfallback::Allow::Nothing,
                        "a documented passthrough example must allow something"
                    );
                    checked += 1;
                }
                "toml" if block.contains("[[exception]]") => {
                    let read = varve_core::toolchain::parse_exceptions(&block)
                        .expect("the documented exceptions must parse");
                    assert!(!read.is_empty());
                    checked += 1;
                }
                "toml" if block.contains("[realm.") => {
                    std::fs::write(tmp.join(varve_core::realm::REALMS_FILE), &block).unwrap();
                    let names = varve_core::realm::realm_names(&tmp)
                        .expect("the documented varve-realms.toml must parse");
                    let first = names.first().expect("it must define a realm").clone();
                    varve_core::realm::resolve_realm(&tmp, &first)
                        .expect("the documented realm must RESOLVE, not merely parse");
                    checked += 1;
                }
                // BEFORE the deposit-spec arm: a realm's layer.toml also has
                // `[[tool]]`, and would otherwise be parsed as a deposit spec
                // and fail on `[realm]`. `[varve]` is what makes a block A
                // LAYER MANIFEST — same reasoning as the pin arm above.
                // `assembler_env`, not merely `parse`: a documented manifest
                // that parses but cannot be TRANSLATED is a broken example,
                // and translation is the whole job.
                "toml" if block.contains("[varve]") => {
                    let m = varve_core::layerspec::parse_layer_manifest(&block)
                        .expect("the documented layer.toml must parse as a layer manifest");
                    // It must TRANSLATE — or refuse for the one reason a
                    // documented manifest is allowed to: it uses a feature the
                    // env encoding cannot carry. `layout = "sdk"` is that case,
                    // and the refusal IS the documented behaviour (`varve docs
                    // sdk`), so accepting it here keeps the check honest rather
                    // than deleting it. Any OTHER translation failure is still
                    // a broken example.
                    match varve_core::layerspec::assembler_env(&m) {
                        Ok(_) => {}
                        Err(varve_core::layerspec::LayerSpecError::LayoutNotEncodable {
                            ..
                        }) => {}
                        Err(e) => panic!(
                            "the documented layer.toml must TRANSLATE, or refuse \
                             as unencodable: {e}"
                        ),
                    }
                    checked += 1;
                }
                "toml" if block.contains("[[tool]]") || block.contains("[tool.runner]") => {
                    varve_core::deposit::parse_deposit_spec(&block)
                        .expect("the documented deposit spec must parse");
                    checked += 1;
                }
                // A FOREIGN tool's config — `wkg`'s, not varve's — so there
                // is no varve parser to feed it to. Checking it is valid TOML
                // would be the weak version: the way this example goes wrong
                // is by drifting from the stanza varve actually PRINTS, and a
                // consumer pasting a stanza varve no longer emits gets a
                // registry that resolves nothing. So it is checked against the
                // function that emits it — a differential oracle, not an
                // instance test.
                "toml" if block.contains("[registry.") => {
                    let reg = block
                        .split_once("[registry.\"")
                        .and_then(|(_, r)| r.split_once("\".local]"))
                        .map(|(name, _)| name)
                        .expect("a documented wkg stanza must name a registry");
                    let root = block
                        .split_once("root = \"")
                        .and_then(|(_, r)| r.split_once('"'))
                        .map(|(path, _)| path)
                        .expect("a documented wkg stanza must name a root");
                    // Compare the TEMPLATE, not the rendered text. Feeding
                    // the block's own values back into `wkg_stanza` and
                    // comparing the result would pass for any block of this
                    // shape, which a negative control caught it doing. With
                    // the two values blanked out on both sides, a change to
                    // the key path, the field name, the quoting or the order
                    // fails — which is the drift that strands a consumer.
                    let probe = varve_core::witexport::wkg_stanza(
                        "\u{1}REG\u{1}",
                        std::path::Path::new("\u{1}ROOT\u{1}"),
                    );
                    let documented = block
                        .replace(reg, "\u{1}REG\u{1}")
                        .replace(root, "\u{1}ROOT\u{1}");
                    assert_eq!(
                        probe.trim(),
                        documented.trim(),
                        "the documented wkg stanza has a different SHAPE from what \
                         `wkg_stanza` prints — a consumer pasting it would configure \
                         a registry that resolves nothing"
                    );
                    checked += 1;
                }
                "json" if block.contains("\"line\"") => {
                    serde_json::from_str::<varve_core::linestatus::LineStatus>(&block)
                        .expect("the documented line-status document must parse");
                    checked += 1;
                }
                // Every OTHER documented json block must at least be json.
                // Before this arm such a block reached no parser at all, so a
                // sketch full of ellipses read as a document a consumer could
                // paste into `jq`. It cannot be typed here — these are shapes
                // varve prints, not shapes it parses — but "is it valid JSON"
                // is the check that was missing entirely.
                "json" => {
                    serde_json::from_str::<serde_json::Value>(&block)
                        .expect("a documented json example must be valid json");
                    checked += 1;
                }
                _ => {}
            }
            if lang.as_str() == "toml" && checked == before {
                unclassified.push(block.lines().next().unwrap_or("").trim().to_string());
            }
        }
        let _ = std::fs::remove_dir_all(&tmp);
        // Every structured block must reach a parser. `sh` and text blocks are
        // handled by `every_documented_command_is_a_real_command`; a toml or
        // json block that matches no arm is a silent hole, which is how a
        // broken pin example survived.
        assert!(
            unclassified.is_empty(),
            "{} structured block(s) reached no parser — a silent skip is how a \
             broken example survives the gate: {unclassified:?}",
            unclassified.len()
        );
        assert!(
            checked >= 6,
            "the docs claim to cover every hand-written file; only {checked} \
             example(s) were machine-checked against a real parser (REQ-DOCS-003)"
        );
    }

    // rivet: verifies REQ-DOCS-002
    #[test]
    fn the_docs_teach_the_facts_a_user_is_rejected_for_not_knowing() {
        // Not "a topic exists" — the audit's specific findings. Every entry is
        // something 10 of 10 personas learned from a serde parse error instead
        // of from the docs, and each one REJECTS a file when it is missing.
        let must_appear: &[(&str, &str)] = &[
            // Required, appeared in no topic at all: a pin written strictly
            // from the docs was rejected.
            ("manifest-version", "config-reference"),
            // How a crate is deposited. Undocumented, which made three of four
            // export adapters unexercisable outside the project.
            ("kind = \"crate\"", "config-reference"),
            // "no topic matches"
            ("VARVE_ROOT", "environment"),
            ("VARVE_TRUST_ROOT", "environment"),
            // The four hand-authored file formats.
            ("varve.toml", "config-reference"),
            ("varve-realms.toml", "config-reference"),
            ("trust-root", "config-reference"),
            ("[[include]]", "config-reference"),
        ];
        for (fact, topic) in must_appear {
            let body = topics()
                .iter()
                .find(|t| t.slug == *topic)
                .unwrap_or_else(|| panic!("topic '{topic}' must exist"))
                .body;
            assert!(
                body.contains(fact),
                "topic '{topic}' must teach `{fact}` — a user who does not know it \
                 has their file REJECTED (REQ-DOCS-002)"
            );
        }
    }

    // rivet: verifies REQ-DOCS-002
    #[test]
    fn the_task_topics_walk_a_user_through_a_sequence() {
        // A task topic that names one command is a reference page wearing a
        // task's title. The audit found no task-shaped topic anywhere, so the
        // three flagship features shipped with no entry point.
        for name in ["getting-started", "own-realm"] {
            let body = topics().iter().find(|t| t.slug == name).unwrap().body;
            let commands = body.matches("varve ").count();
            assert!(
                commands >= 4,
                "task topic '{name}' names {commands} varve invocation(s); a task is a \
                 SEQUENCE, not a single command (REQ-DOCS-002)"
            );
        }
    }

    // rivet: verifies REQ-DOCS-003
    // rivet: verifies REQ-DOCS-004
    #[test]
    fn the_workflow_topics_exist() {
        // Two audits found the docs unusable for files and tasks while the
        // subcommand gate reported green — "the gate is not merely weak; it
        // actively certifies the hole".
        let missing = missing_required_topics();
        assert!(
            missing.is_empty(),
            "required workflow topics missing (REQ-DOCS-003): {missing:?}"
        );
    }

    // rivet: verifies REQ-DOCS-003
    #[test]
    fn topics_a_user_must_act_on_show_a_worked_example() {
        // A topic can exist and teach nothing. Personas recovered four file
        // formats from serde parse errors rather than from these pages.
        let bare = topics_without_examples();
        assert!(
            bare.is_empty(),
            "these topics must show a literal example, not describe one \
             (REQ-DOCS-003): {bare:?}"
        );
    }

    // rivet: verifies REQ-CIGATE-001
    #[test]
    fn every_shipped_doc_file_is_reachable_as_a_topic() {
        // `concept-root-ceremony.md` was written, shipped, and cross-referenced
        // from two other topics while nothing registered it: `varve docs
        // root-ceremony` printed "unknown topic" and EVERY gate stayed green,
        // because the coverage check only ever looked at clap subcommands and
        // `REQUIRED_TOPICS`. A file nothing points at was invisible to it —
        // the same shape as an exit-code table nothing verifies.
        //
        // This closes it from the other direction: the DIRECTORY is the source
        // of truth, and a `.md` no topic registers fails the build.
        let dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/docs"));
        let registered: std::collections::BTreeSet<&str> =
            topics().iter().filter_map(|t| t.file).collect();
        let mut orphans = Vec::new();
        let mut seen = 0;
        for entry in std::fs::read_dir(dir).expect("the docs directory must be readable") {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            if !name.ends_with(".md") {
                continue;
            }
            seen += 1;
            if !registered.contains(name.as_str()) {
                orphans.push(name);
            }
        }
        assert!(
            orphans.is_empty(),
            "these files ship in the binary's docs directory and no topic registers them, so \
             `varve docs <topic>` cannot reach them: {orphans:?}"
        );
        // …and the check is not vacuous because the directory read empty.
        assert_eq!(
            seen,
            registered.len(),
            "the docs directory holds {seen} .md file(s) and the registry names {} — every \
             registered file must exist and every existing file must be registered",
            registered.len()
        );
    }

    // rivet: verifies REQ-CIGATE-001
    #[test]
    fn every_topic_title_is_greppable_and_attributed_to_its_own_topic() {
        // `--grep` searched bodies only. The one string a reader is most likely
        // to type is the TITLE they just read in `varve docs`, and it matched
        // nothing — so the command could not be used to find a topic, and could
        // not gate on one either.
        //
        // Exhaustive on purpose. A single hand-picked needle is how the first
        // version of the CLI test for this passed BEFORE the fix was written:
        // the substring it grepped happened to appear in another topic's body.
        for t in topics() {
            let hits = grep(t.title);
            assert!(
                hits.iter().any(|(slug, _)| *slug == t.slug),
                "grepping the title of '{}' ({:?}) does not find it",
                t.slug,
                t.title
            );
        }
    }

    // rivet: verifies REQ-CIGATE-001
    #[test]
    fn grep_reports_which_field_matched() {
        // A hit has to say whether the title or the body carried it, or a
        // pipeline cannot tell "this topic is ABOUT x" from "x is mentioned
        // once in passing".
        assert!(
            !grep("exit code").is_empty(),
            "the exit-code contract must be greppable — it returned nothing across all fifty \
             topics, which is why two personas could not write the CI gate"
        );
        assert!(
            grep("Exit codes — the contract a pipeline gates on")
                .iter()
                .any(|(slug, line)| *slug == "exit-codes" && line.starts_with("title:")),
            "a title hit must be labelled as one"
        );
        assert!(
            grep("root-ceremony")
                .iter()
                .any(|(slug, line)| *slug == "root-ceremony" && line.starts_with("topic:")),
            "a slug hit must be labelled as one"
        );
    }

    // rivet: verifies REQ-DOCS-001
    #[test]
    fn topics_are_findable_and_greppable() {
        assert!(find("air-gap").is_some());
        assert!(find("install").is_some());
        assert!(find("nonexistent").is_none());
        // A concept every topic set should mention.
        assert!(
            !grep("verify").is_empty(),
            "grep should find 'verify' somewhere"
        );
    }

    // rivet: verifies REQ-DOCS-001
    #[test]
    fn topic_list_renders_as_machine_readable_json() {
        let v: serde_json::Value = serde_json::from_str(&render_json(None)).unwrap();
        let arr = v.as_array().expect("--format json list is a JSON array");
        assert_eq!(arr.len(), topics().len());
        // Every entry carries slug + title; the list form omits the body.
        let first = &arr[0];
        assert!(first.get("slug").and_then(|s| s.as_str()).is_some());
        assert!(first.get("title").and_then(|s| s.as_str()).is_some());
        assert!(first.get("body").is_none(), "list form omits bodies");
    }

    // rivet: verifies REQ-DOCS-001
    #[test]
    fn single_topic_renders_as_json_with_body() {
        let v: serde_json::Value = serde_json::from_str(&render_json(Some("air-gap"))).unwrap();
        assert_eq!(v.get("slug").and_then(|s| s.as_str()), Some("air-gap"));
        assert!(
            v.get("body").and_then(|s| s.as_str()).unwrap().len() > 40,
            "single-topic JSON carries the full body"
        );
    }

    // rivet: verifies REQ-DOCS-001
    #[test]
    fn no_topic_body_is_empty() {
        for t in topics() {
            assert!(
                t.body.trim().len() > 40,
                "topic {} is too short to be real documentation",
                t.slug
            );
        }
    }
}
