//! `varve-producer` — assemble, sign and publish a layer (REQ-PRODUCER-002).
//!
//! A SEPARATE binary from `varve`, deliberately. `varve` contacts no network,
//! and that claim is load-bearing in `varve docs air-gap` and the threat
//! model; this program fetches releases, verifies signatures over the network
//! and pushes to a registry. Keeping them apart keeps that claim true.

use clap::{CommandFactory, Parser};
use varve_producer::cli::{Cli, Cmd};
use varve_producer::{
    advisorywatch, asset, binfmt, deposit, docs, forge::Forge, gh, gh::CommandRunner, immutable,
    ingest, nextlayer, orchestrate, plan, registry, scan, source,
};

/// `GH_HOST` is what `gh` itself uses to target an instance, so varve reads
/// the same variable rather than inventing a second one.
fn forge_from_env() -> Forge {
    Forge::from_env(
        std::env::var("GH_HOST").ok().as_deref(),
        std::env::var("VARVE_OIDC_ISSUER").ok().as_deref(),
    )
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().cmd {
        Cmd::Plan {
            manifest,
            platforms,
        } => {
            let text = std::fs::read_to_string(&manifest)
                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", manifest.display()))?;
            let m = varve_core::layerspec::parse_layer_manifest(&text)?;
            let owned: Vec<String> = if platforms.is_empty() {
                asset::DEFAULT_PLATFORMS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            } else {
                platforms
            };
            let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
            let items = plan::plan(&m, &refs)?;
            let rels = plan::releases(&items);
            println!(
                "{} payload(s) from {} release(s), realm '{}'",
                items.len(),
                rels.len(),
                m.realm.name
            );
            let unverified = rels
                .iter()
                .filter(|(repo, _)| {
                    items
                        .iter()
                        .any(|i| &i.repo == repo && i.unverified_reason.is_some())
                })
                .count();
            if unverified > 0 {
                println!("{unverified} release(s) carry NO proof of origin (opt-in recorded)");
            }
            for w in plan::unbound_warnings(&items) {
                println!("{w}");
            }
            for i in &items {
                println!(
                    "  {:<14} {:<24} {:<26} {}{}",
                    i.name,
                    i.repo,
                    i.platform.as_deref().unwrap_or("(portable)"),
                    i.asset,
                    if i.unverified_reason.is_some() {
                        "  [unverified]"
                    } else {
                        ""
                    }
                );
                // A hub is fetched under a tag that is not the payload's
                // version. That divergence was invisible here while nothing
                // read `release`, so say it out loud rather than leaving an
                // operator to infer the tag from the version.
                if i.release != i.version {
                    println!(
                        "  {:<14} {:<24} fetched from release {} (payload version {})",
                        "", "", i.release, i.version
                    );
                }
            }
            Ok(())
        }
        Cmd::Deposit {
            manifest,
            stage: stage_root,
            layer,
            counter,
            platforms,
            previous,
            present_digests,
        } => {
            let forge = forge_from_env();
            let text = std::fs::read_to_string(&manifest)
                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", manifest.display()))?;
            let m = varve_core::layerspec::parse_layer_manifest(&text)?;
            let owned: Vec<String> = if platforms.is_empty() {
                asset::DEFAULT_PLATFORMS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            } else {
                platforms
            };
            let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
            let mut planned = plan::plan(&m, &refs)?;
            plan::anchor_key_files(&mut planned, &manifest);
            for w in plan::unbound_warnings(&planned) {
                eprintln!("{w}");
            }

            let prev = match &previous {
                Some(p) => deposit::previous_from_spec(&std::fs::read_to_string(p)?)?,
                None => Default::default(),
            };
            let present = match &present_digests {
                Some(p) => deposit::parse_present_digests(&std::fs::read_to_string(p)?),
                None => Default::default(),
            };
            // From the MANIFEST first, then the environment. `plan` read the
            // manifest's `unverified-reason` and printed "opt-in recorded"
            // while this path read only UNVERIFIED_INGEST, so a realm that
            // stated its reason in layer.toml — reviewed, committed, signed
            // into the layer — had its deposit refused with a message telling
            // it to set an environment variable instead.
            let optins = ingest::optins_in_force(
                planned.iter().filter_map(|p| {
                    p.unverified_reason
                        .as_ref()
                        .map(|why| (p.repo.clone(), why.clone()))
                }),
                &std::env::var("UNVERIFIED_INGEST").unwrap_or_default(),
            );

            let downloads = stage_root.join("downloads");
            let scratch = stage_root.join("extract");
            let src = source::GhSource::new(source::Spawn, forge.clone(), &downloads);
            eprintln!(
                "assembling {} payload(s) for realm '{}' from {}",
                planned.len(),
                m.realm.name,
                forge.host
            );
            // Carry-forward, ACTED ON (REQ-REUSEBLOB-001). The earlier design
            // wanted a spec entry naming a digest instead of a path, so the
            // deposit would reference a blob it never held; that was abandoned
            // because a layout missing its blobs is not the artifact of record
            // it gets uploaded as. The bytes come from the DESTINATION
            // REGISTRY instead — which clause 4 of REQ-CARRYFORWARD-001
            // already requires to hold them before reuse is permitted, so the
            // check that makes reuse safe and the source that makes it
            // possible are the same check.
            //
            // The saving is smaller than first claimed and worth stating
            // plainly: not zero bytes, but one host instead of four upstream
            // CDNs, no upstream rate limits, and no re-verification of an
            // unchanged upstream release.
            //
            // The registry comes from the MANIFEST, never a literal — the same
            // rule the deposit workflow follows, so there is one place the
            // realm is defined.
            let reuse_repo = m.realm.registry.trim_start_matches("oci://").to_string();
            let reuse_dir = stage_root.join("reused");
            std::fs::create_dir_all(&reuse_dir)?;
            let reuse_blob = |digest: &str| -> Option<Vec<u8>> {
                let out = reuse_dir.join(digest.replace(':', "-"));
                registry::fetch_blob(&source::Spawn, &reuse_repo, digest, &out)
            };
            let present_check = |digest: &str| present.contains(digest);
            let resolved = orchestrate::run(
                &src,
                &forge,
                &planned,
                &prev,
                &optins,
                &present_check,
                &reuse_blob,
            )?;

            // A payload the layer does not carry on some platform is reported
            // by name. An operator reading a shorter list than they expected
            // should not have to work out which entry went missing.
            let missing = deposit::omitted(&planned, &resolved);
            for note in &missing.notes {
                eprintln!("note: {note}");
            }
            // …but an asset the MANIFEST NAMED and that is not there is a
            // mistake in the manifest, not a gap upstream. Refusing here is
            // what layer 2026.09.18 needed: it shipped without a single Linux
            // build of five tools, and every one of them was a named asset
            // that did not exist.
            if !missing.refusals.is_empty() {
                for r in &missing.refusals {
                    eprintln!("error: {r}");
                }
                anyhow::bail!(
                    "{} named asset(s) do not exist — refusing to deposit a layer that \
                     silently omits what the manifest says it carries",
                    missing.refusals.len()
                );
            }

            let mut tools = Vec::with_capacity(resolved.len());
            for r in &resolved {
                // Two names, not one (REQ-PAYLOADID-001). `binary` is the
                // executable inside the archive; the plan's `name` is what the
                // payload is CALLED in the layer. They are usually equal, which
                // is why one variable served both until a repository needed to
                // contribute two payloads — at which point every entry from
                // that repo wanted the same deposited name and collided.
                let bin = m
                    .tools
                    .iter()
                    .find(|t| t.name == r.plan.name)
                    .and_then(|t| t.binary.clone())
                    .unwrap_or_else(|| r.plan.name.clone());
                let deposited = r.plan.name.clone();
                let version = asset::bare_version(&r.plan.version).to_string();
                // The same function the downloader used, AND the same field:
                // sharing the convention while passing `version` where the
                // downloader passed the release tag is how a hub's bytes were
                // written to one directory and read from another.
                let dl = source::plan_download_dir(&downloads, &r.plan);
                tools.push(deposit::stage_one(
                    &source::Spawn,
                    r,
                    &version,
                    &stage_root,
                    &dl,
                    &scratch,
                    deposit::Names {
                        deposited: &deposited,
                        binary: &bin,
                    },
                )?);
            }

            let spec = deposit::describe(&layer, &m.realm.channel, counter, tools, &m.includes);
            // render() re-parses with varve's own parser and refuses a spec
            // `varve deposit` could not read — before the signing step, not
            // during it.
            let rendered = spec.render()?;
            let out = stage_root.join("deposit-spec.toml");
            std::fs::write(&out, &rendered)?;
            println!("{}", out.display());
            eprintln!(
                "{} payload(s) staged, {} carried forward",
                spec.tools.len(),
                resolved
                    .iter()
                    .filter(|r| matches!(
                        r.decision,
                        varve_producer::carryforward::Decision::Reuse { .. }
                    ))
                    .count()
            );
            Ok(())
        }
        Cmd::Scan {
            manifest,
            format,
            apply,
        } => {
            let json = match format.as_deref() {
                None | Some("text") => false,
                Some("json") => true,
                Some(other) => {
                    eprintln!("error: unknown --format `{other}` (expected `json` or `text`)");
                    std::process::exit(2);
                }
            };
            let text = std::fs::read_to_string(&manifest)?;
            let m = varve_core::layerspec::parse_layer_manifest(&text)?;

            // Through the FORGE, so `GH_HOST` reaches every lookup. The first
            // version of this loop lived here and passed an empty environment,
            // which silently targeted github.com whatever the forge said. On an
            // enterprise instance that fails everywhere — or, worse, succeeds
            // against a same-named repository on the public forge.
            let forge = forge_from_env();
            let answers = scan::latest_releases(&source::Spawn, &forge, &m);

            // TWO PASSES, so the network cost stays proportional to the
            // problem. The first derives every version the TAG implies, which
            // is almost all of them and costs nothing. Only for a payload the
            // tag cannot answer do we ask what the new release actually
            // publishes — a hub's own number is in its asset names
            // (REQ-AUTOBUMP-001), and asking for all of them would spend a
            // request per repository on every scan to learn nothing.
            let none_published: std::collections::BTreeMap<String, Vec<String>> =
                std::collections::BTreeMap::new();
            let mut published: std::collections::BTreeMap<String, Vec<String>> =
                std::collections::BTreeMap::new();
            if let Ok(first) = scan::compare(&m, &answers, &none_published) {
                // A prerelease-only upstream is never derived, so its assets
                // are not worth a request.
                for x in first
                    .iter()
                    .filter(|x| x.derived_version.is_none() && !x.prerelease_only)
                {
                    let argv = gh::release_assets_argv(&x.repo, &x.latest);
                    let out = source::Spawn.run("gh", &argv, &gh::forge_env(&forge));
                    if !out.ok() {
                        // Not fatal: the tag already failed to answer, and a
                        // failed listing simply leaves this payload without a
                        // derivation — which `why_a_person` then reports. It
                        // must never silently become a different answer.
                        continue;
                    }
                    if let Ok(names) = gh::parse_release_assets(&out.stdout) {
                        published.insert(x.repo.clone(), names);
                    }
                }
            }

            match scan::compare(&m, &answers, &published) {
                Ok(mut moved) => {
                    // RE-MEASURE every moved opt-in, through the SAME
                    // ingestion ladder a deposit trusts (REQ-PREPARED-001
                    // clause 2). An `unverified-reason` is a measurement of ONE
                    // release; the scanner establishes the fact again for the
                    // new one rather than carrying the old words forward.
                    //
                    // Through `GhSource::probe`, not a second implementation of
                    // the probes: a scanner that judged "is this release
                    // proven?" by its own rules would be a second opinion on
                    // the exact question the deposit answers, and the two
                    // would drift.
                    let scratch = std::env::temp_dir()
                        .join(format!("varve-scan-remeasure-{}", std::process::id()));
                    // ONE date and ONE probe per RELEASE, not per payload.
                    //
                    // Two tools can come from one release — `wit-bindgen-wrpc`
                    // and `wrpc-wasmtime` both from wrpc v0.17.0 — and varve
                    // REQUIRES them to carry byte-identical reasons. Probing
                    // each separately would ask the same question twice, and a
                    // second answer that differed (a flaky download, the clock
                    // crossing midnight between probes) would yield two
                    // measurements of one release and a manifest varve refuses.
                    let today = nextlayer::today();
                    let mut by_release: std::collections::BTreeMap<
                        (String, String),
                        Option<scan::Remeasured>,
                    > = std::collections::BTreeMap::new();
                    // Not a prerelease-only upstream: it is never bumped here,
                    // so re-measuring its newest prerelease would be wasted.
                    for x in moved
                        .iter_mut()
                        .filter(|x| x.unverified_reason.is_some() && !x.prerelease_only)
                    {
                        let key = (x.repo.clone(), x.latest.clone());
                        if let Some(done) = by_release.get(&key) {
                            x.remeasured = done.clone();
                            continue;
                        }
                        let src = source::GhSource::new(source::Spawn, forge.clone(), &scratch);
                        let probe =
                            match orchestrate::Source::probe(&src, &forge, &x.repo, &x.latest) {
                                Ok(p) => p,
                                // A probe that could not run leaves the payload
                                // un-remeasured, which `why_a_person` reports. It
                                // must never become a guessed answer — and it is
                                // remembered, so a sibling tool is not probed again
                                // and given a different answer.
                                Err(_) => {
                                    by_release.insert(key, None);
                                    continue;
                                }
                            };
                        let r = Some(scan::remeasure(
                            &x.repo,
                            &x.latest,
                            &today,
                            probe.has_sums,
                            probe.has_cosign_bundle,
                            probe.cosign.as_ref().map(|r| r.is_ok()),
                            match probe.attestation {
                                ingest::AttestationProbe::Verified { .. } => Some(true),
                                ingest::AttestationProbe::Rejected(_) => Some(false),
                                _ => None,
                            },
                        ));
                        by_release.insert(key, r.clone());
                        x.remeasured = r;
                    }
                    let _ = std::fs::remove_dir_all(&scratch);
                    let moved = moved;

                    // `--apply` writes the manifest IN PLACE, after `moved`
                    // is fully computed and re-measured — never before, since
                    // the proposal it writes is exactly what the rest of this
                    // arm is about to report. `apply` itself is pure; all the
                    // I/O (and the atomic write) lives here.
                    if apply {
                        match varve_producer::apply::apply(&text, &moved) {
                            Ok((new_text, changes)) => {
                                if changes.is_empty() {
                                    // CLAUSE 7: nothing auto-bumpable. Do not
                                    // even touch the file.
                                } else {
                                    // Write to a temp file in the SAME
                                    // directory, then rename over the
                                    // original — so a failure anywhere after
                                    // this point (or a process killed mid-
                                    // write) never leaves a half-written
                                    // manifest on disk.
                                    let mut tmp_name = manifest
                                        .file_name()
                                        .map(std::ffi::OsString::from)
                                        .unwrap_or_else(|| std::ffi::OsString::from("layer.toml"));
                                    tmp_name.push(format!(".tmp-{}", std::process::id()));
                                    let tmp_path = manifest.with_file_name(tmp_name);
                                    std::fs::write(&tmp_path, &new_text).map_err(|e| {
                                        anyhow::anyhow!("cannot write {}: {e}", tmp_path.display())
                                    })?;
                                    std::fs::rename(&tmp_path, &manifest).map_err(|e| {
                                        let _ = std::fs::remove_file(&tmp_path);
                                        anyhow::anyhow!(
                                            "cannot replace {} with the prepared proposal: {e}",
                                            manifest.display()
                                        )
                                    })?;
                                    for c in &changes {
                                        eprintln!("applied: {c}");
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("error: {e}");
                                std::process::exit(1);
                            }
                        }
                    }

                    if json {
                        let out: Vec<_> = moved
                            .iter()
                            .map(|x| {
                                serde_json::json!({
                                    "name": x.name, "repo": x.repo,
                                    "pinned": x.pinned, "latest": x.latest,
                                    "payload_version": x.payload_version,
                                    // THE PROPOSAL. A realm applies this
                                    // rather than deriving a version of its
                                    // own, so the rule lives in one place
                                    // (REQ-AUTOBUMP-001). Absent means no
                                    // derivation applied, and `needs_a_person`
                                    // then says so.
                                    "derived_version": x.derived_version,
                                    "auto_bumpable": x.auto_bumpable(),
                                    "prerelease_only": x.prerelease_only,
                                    // WHY not, when it is not. A consumer that
                                    // proposes a bump needs to know which work
                                    // a person must do: read release notes, or
                                    // re-measure the new release's proof.
                                    "needs_a_person": x.why_a_person(),
                                    // The re-measurement, for a payload that
                                    // carries an opt-in. A realm writes
                                    // `measured` into `[tool.unverified]`, or
                                    // removes the opt-in when proof now exists.
                                    "remeasured": x.remeasured.as_ref().map(|r| match r {
                                        scan::Remeasured::ProofNowExists { mechanism } => {
                                            serde_json::json!({ "proof_now_exists": mechanism })
                                        }
                                        scan::Remeasured::StillUnproven { measured } => {
                                            serde_json::json!({ "measured": measured })
                                        }
                                    }),
                                })
                            })
                            .collect();
                        println!(
                            "{}",
                            serde_json::json!({ "command": "scan", "moved": out,
                                                "count": moved.len() })
                        );
                    } else if moved.is_empty() {
                        println!("nothing moved");
                    } else {
                        for x in &moved {
                            // ONE decider for both renderings. This arm used to
                            // match `payload_version` itself, so it marked the
                            // hub case and silently called an opt-in payload
                            // bumpable — the same split answer varve#249 is
                            // about, in the half a person actually reads.
                            let note = match x.why_a_person() {
                                Some(why) => format!("\tNOT auto-bumpable: {why}"),
                                None => String::new(),
                            };
                            println!("{}\t{}\t{}{}", x.name, x.pinned, x.latest, note);
                        }
                    }
                    Ok(())
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Cmd::Docs {
            topic,
            grep,
            coverage,
            strict,
            format,
        } => {
            let json = match format.as_deref() {
                None | Some("text") => false,
                Some("json") => true,
                Some(other) => {
                    eprintln!("error: unknown --format `{other}` (expected `json` or `text`)");
                    std::process::exit(2);
                }
            };
            if topic.as_deref() == Some("check") && coverage {
                let gaps = docs::coverage_gaps(&Cli::command());
                if json {
                    println!(
                        "{}",
                        serde_json::json!({ "command": "docs", "undocumented": gaps })
                    );
                } else if gaps.is_empty() {
                    println!(
                        "docs coverage: OK — {} subcommand(s) documented, {} topic(s)",
                        Cli::command().get_subcommands().count(),
                        docs::topics().len()
                    );
                } else {
                    for g in &gaps {
                        eprintln!("undocumented subcommand: {g}");
                    }
                }
                if strict && !gaps.is_empty() {
                    std::process::exit(1);
                }
                return Ok(());
            }
            if let Some(q) = grep {
                for t in docs::grep(&q) {
                    println!("{:<16} {}", t.slug, t.title);
                }
                return Ok(());
            }
            match topic {
                None => {
                    if json {
                        let list: Vec<_> = docs::topics()
                            .iter()
                            .map(|t| serde_json::json!({"slug": t.slug, "title": t.title}))
                            .collect();
                        println!("{}", serde_json::json!({"topics": list}));
                    } else {
                        print!("{}", docs::render_list());
                    }
                }
                Some(slug) => match docs::find(&slug) {
                    Some(t) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::json!({"slug": t.slug, "title": t.title, "body": t.body})
                            );
                        } else {
                            print!("{}", t.body);
                        }
                    }
                    None => {
                        eprintln!("error: no topic {slug:?}. `varve-producer docs` lists them.");
                        std::process::exit(2);
                    }
                },
            }
            Ok(())
        }
        Cmd::NextLayer { repo, line, format } => {
            let json = match format.as_deref() {
                None | Some("text") => false,
                Some("json") => true,
                Some(other) => {
                    eprintln!("error: unknown --format `{other}` (expected `json` or `text`)");
                    std::process::exit(2);
                }
            };
            let line = line.unwrap_or_else(nextlayer::current_line);
            let runner = source::Spawn;

            // The listing must be READ, not inferred. A registry that cannot
            // answer stops this: guessing an id here is signed by whatever runs
            // next, with nobody in between.
            let d = runner.run("oras", &registry::tags_argv(&repo), &[]);
            if d.code == 127 {
                eprintln!("error: oras is not on PATH — cannot read the published record");
                std::process::exit(1);
            }
            if !d.ok() {
                eprintln!(
                    "error: could not list the tags of {repo}: {}\n\
                     Refusing to derive a layer id from a record this program could not read.",
                    d.stderr.trim()
                );
                std::process::exit(1);
            }
            let tags = registry::parse_tags(&d.stdout);

            let layer = match nextlayer::next_layer_id(&tags, &line) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            };

            let counter = match nextlayer::highest_published(&tags, &line) {
                None => nextlayer::next_counter(None),
                Some((highest, _)) => {
                    let m =
                        runner.run("oras", &registry::fetch_manifest_argv(&repo, &highest), &[]);
                    if !m.ok() {
                        eprintln!("error: could not fetch the manifest of {highest}");
                        std::process::exit(1);
                    }
                    let digest = match nextlayer::baseline_digest(&m.stdout, &highest) {
                        Ok(d) => d,
                        Err(e) => {
                            eprintln!("error: {e}");
                            std::process::exit(1);
                        }
                    };
                    let tmp = std::env::temp_dir()
                        .join(format!("varve-baseline-{}", digest.replace(':', "-")));
                    let Some(bytes) = registry::fetch_blob(&runner, &repo, &digest, &tmp) else {
                        eprintln!("error: could not fetch the baseline line-status of {highest}");
                        std::process::exit(1);
                    };
                    let _ = std::fs::remove_file(&tmp);
                    match nextlayer::counter_in_envelope(&bytes, &highest) {
                        Ok(c) => nextlayer::next_counter(Some(c)),
                        Err(e) => {
                            eprintln!("error: {e}");
                            std::process::exit(1);
                        }
                    }
                }
            };

            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "command": "next-layer", "line": line,
                        "layer": layer, "counter": counter
                    })
                );
            } else {
                println!("{layer}\t{counter}");
            }
            Ok(())
        }
        Cmd::PublishCheck {
            repo,
            layer,
            digest,
            replace_published,
            format,
        } => {
            // An unvalidated --format silently produced human output for
            // `--format JSON` or `--format yaml`, leaving a workflow's `jq` to
            // discover it downstream. Unknown values exit 2, per the CLI
            // conventions for a bad flag.
            let json = match format.as_deref() {
                None | Some("text") => false,
                Some("json") => true,
                Some(other) => {
                    eprintln!("error: unknown --format `{other}` (expected `json` or `text`)");
                    std::process::exit(2);
                }
            };
            let digest = match immutable::parse_digest(&digest) {
                Ok(d) => d,
                Err(why) => {
                    eprintln!("error: --digest {why}");
                    std::process::exit(2);
                }
            };
            let existing = registry::lookup(&source::Spawn, &repo, &layer)?;
            let verdict = immutable::decide(&existing, &digest);
            let (state, publish, refusal) = match &verdict {
                immutable::Verdict::Publish => ("publish", true, None),
                immutable::Verdict::AlreadyPublished => ("already-published", false, None),
                immutable::Verdict::WouldReplace { existing, incoming } => (
                    "would-replace",
                    replace_published,
                    Some(immutable::Refusal {
                        layer: layer.clone(),
                        existing: existing.clone(),
                        incoming: incoming.clone(),
                    }),
                ),
            };
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "command": "publish-check",
                        "layer": layer,
                        "repo": repo,
                        "verdict": state,
                        "publish": publish,
                        "existing": match &existing {
                            immutable::Existing::At(d) => serde_json::Value::String(d.clone()),
                            immutable::Existing::Absent => serde_json::Value::Null,
                        },
                        "incoming": digest,
                    })
                );
            }
            match (&refusal, replace_published) {
                (Some(r), false) => return Err(anyhow::anyhow!("{r}")),
                (Some(r), true) => {
                    // Loud, and on stderr, so it appears in the log of the run
                    // that did it rather than only in someone's shell history.
                    eprintln!(
                        "::warning::REPLACING published layer {} — was {}, now {}.                          Anyone who already resolved this id keeps the old bytes.",
                        r.layer, r.existing, r.incoming
                    );
                }
                (None, _) => {}
            }
            if !json {
                match &verdict {
                    immutable::Verdict::Publish => {
                        println!("publish        {layer} is not yet published in {repo}")
                    }
                    immutable::Verdict::AlreadyPublished => println!(
                        "already        {layer} is already published in {repo} at {digest} — nothing to do"
                    ),
                    immutable::Verdict::WouldReplace { existing, .. } => {
                        println!("replacing      {layer} was {existing} in {repo}")
                    }
                }
            }
            Ok(())
        }
        Cmd::Arch { file, platform } => {
            let bytes = std::fs::read(&file)
                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", file.display()))?;
            let format = binfmt::check_platform(&file.display().to_string(), &bytes, &platform)?;
            println!("{:<28} {format:?}", platform);
            Ok(())
        }
        Cmd::Forge => {
            let f = forge_from_env();
            println!("host        {}", f.host);
            println!("oidc issuer {}", f.oidc_issuer);
            if !f.is_public_github() {
                println!(
                    "note        build-provenance availability differs by GitHub \
                     Enterprise Server version; a release publishing a \
                     cosign-signed SHA256SUMS.txt does not depend on it."
                );
            }
            Ok(())
        }
        Cmd::Assets {
            template,
            version,
            release,
            available,
            platforms,
        } => {
            let release = release.unwrap_or_else(|| version.clone());
            let owned: Vec<String> = if platforms.is_empty() {
                asset::DEFAULT_PLATFORMS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            } else {
                platforms
            };
            let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
            let sel = asset::select(&template, &version, &release, &refs, &available)?;
            for (platform, name) in &sel.matched {
                if platform.is_empty() {
                    println!("match  (portable)  {name}");
                } else {
                    println!("match  {platform}  {name}");
                }
            }
            for name in &sel.missing {
                println!("absent {name}");
            }
            // Nothing anywhere is the 2026.08.3 defect: a layer that assembles,
            // signs and publishes while missing a tool it claims to carry.
            if sel.matched.is_empty() {
                anyhow::bail!(
                    "template {template:?} matched no asset on any platform — \
                     the payload would be dropped from a layer that still signs"
                );
            }
            Ok(())
        }
        Cmd::Advisories {
            manifest,
            today,
            json,
        } => {
            let repo_root = manifest
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(std::path::Path::to_path_buf)
                .unwrap_or_else(|| std::path::PathBuf::from("."));
            let today = today.unwrap_or_else(nextlayer::today);
            let forge = forge_from_env();

            let text = std::fs::read_to_string(&manifest)
                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", manifest.display()))?;
            let m = varve_core::layerspec::parse_layer_manifest(&text)?;
            let registry = varve_core::RegistrySource::parse(&m.realm.registry)?;

            let scratch =
                std::env::temp_dir().join(format!("varve-advisories-{}", std::process::id()));
            let gh_source = source::GhSource::new(source::Spawn, forge.clone(), &scratch);

            let result = advisorywatch::run(&repo_root, &gh_source, &registry, &today);
            let _ = std::fs::remove_dir_all(&scratch);

            let report = match result {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            };

            if json {
                println!(
                    "{}",
                    serde_json::json!({ "command": "advisories", "report": report })
                );
            } else {
                print!("{}", advisorywatch::human_summary(&report));
            }
            Ok(())
        }
    }
}
