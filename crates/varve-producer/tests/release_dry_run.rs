//! A release dry run builds and publishes nothing (REQ-RELDRYRUN-001).
//!
//! `release.yml` can be dispatched with `dry_run: true` to build the whole
//! target matrix at a chosen commit before that commit is tagged, so a release
//! run is never the first build of a target. The danger is the reverse: a dry
//! run that signs, attests, uploads or files an issue. A job's `needs` does not
//! protect against that, because a job with `always()` in its `if:` runs even
//! when everything it needs was skipped. So every job that can write, sign,
//! attest or publish must exclude the dry run in its OWN `if:`.

use yaml_rust2::{Yaml, YamlLoader};

fn release() -> Yaml {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.github/workflows/release.yml");
    let text =
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()));
    YamlLoader::load_from_str(&text)
        .expect("release.yml parses")
        .remove(0)
}

fn jobs(w: &Yaml) -> Vec<(String, Yaml)> {
    w["jobs"]
        .as_hash()
        .expect("release.yml has jobs")
        .iter()
        .map(|(k, v)| (k.as_str().expect("job id").to_string(), v.clone()))
        .collect()
}

/// Write permissions, a signing or attesting action, or a command that
/// publishes or files something: what a dry run must never reach.
fn can_write_sign_or_publish(job: &Yaml) -> Option<String> {
    if let Some(perms) = job["permissions"].as_hash() {
        for (k, v) in perms {
            if v.as_str() == Some("write") {
                return Some(format!("permission {}: write", k.as_str().unwrap_or("?")));
            }
        }
    }
    for step in job["steps"].as_vec().into_iter().flatten() {
        let uses = step["uses"].as_str().unwrap_or("");
        for action in [
            "sigstore/cosign-installer",
            "actions/attest-build-provenance",
        ] {
            if uses.starts_with(action) {
                return Some(format!("uses {action}"));
            }
        }
        let run = step["run"].as_str().unwrap_or("");
        for cmd in [
            "gh release create",
            "gh release upload",
            "gh release edit",
            "gh issue",
            "cosign sign",
            "cargo publish",
            "report-hosted-macos.sh",
        ] {
            if run.contains(cmd) {
                return Some(format!("runs `{cmd}`"));
            }
        }
    }
    None
}

fn condition(job: &Yaml) -> String {
    match &job["if"] {
        Yaml::String(s) => s.clone(),
        Yaml::Boolean(b) => b.to_string(),
        _ => String::new(),
    }
}

// rivet: verifies REQ-RELDRYRUN-001
#[test]
fn a_dry_run_is_an_input_that_defaults_off() {
    let w = release();
    let inputs = &w["on"]["workflow_dispatch"]["inputs"];
    let dry = &inputs["dry_run"];
    assert_eq!(
        dry["type"].as_str(),
        Some("boolean"),
        "dry_run must be a boolean input"
    );
    assert_eq!(
        dry["default"].as_bool(),
        Some(false),
        "dry_run must default to false: a dispatch that forgets it is a real release run"
    );
    assert!(
        inputs["ref"].as_hash().is_some(),
        "a dry run needs a ref input naming the commit to build"
    );
}

// rivet: verifies REQ-RELDRYRUN-001
#[test]
fn no_job_that_writes_signs_or_publishes_runs_in_a_dry_run() {
    let w = release();
    let mut guarded = Vec::new();
    for (id, job) in jobs(&w) {
        let Some(why) = can_write_sign_or_publish(&job) else {
            continue;
        };
        let cond = condition(&job);
        assert!(
            cond.contains("!inputs.dry_run"),
            "job `{id}` can write, sign or publish ({why}) but its own if: does not \
             exclude a dry run (if: `{cond}`). `needs` is not enough: always() runs \
             a job whose needs were skipped."
        );
        guarded.push(id);
    }
    // The classifier must find the jobs it exists for, or the loop above
    // passes over nothing.
    for must in ["create-release", "report-install-script"] {
        assert!(
            guarded.iter().any(|g| g == must),
            "`{must}` was not recognised as a job that writes, signs or publishes; \
             found {guarded:?}"
        );
    }
}

// rivet: verifies REQ-RELDRYRUN-001
#[test]
fn a_dry_run_builds_every_target_at_the_requested_ref() {
    let w = release();
    for (id, job) in jobs(&w) {
        if id != "version-guard" && id != "build-binaries" {
            continue;
        }
        assert!(
            !condition(&job).contains("dry_run"),
            "`{id}` must run in a dry run: the point is to build the matrix"
        );
        let checkout = job["steps"]
            .as_vec()
            .expect("steps")
            .iter()
            .find(|s| {
                s["uses"]
                    .as_str()
                    .unwrap_or("")
                    .starts_with("actions/checkout")
            })
            .unwrap_or_else(|| panic!("`{id}` checks out the source"));
        let r = checkout["with"]["ref"].as_str().unwrap_or("");
        assert!(
            r.contains("inputs.dry_run") && r.contains("inputs.ref"),
            "`{id}` must check out inputs.ref in a dry run, not the tag (ref: `{r}`)"
        );
    }
}

/// A dry run builds an arbitrary ref. If it saved a build cache under the
/// key a release restores, the next release build would start from objects
/// compiled at that ref. So every cache step only restores in a dry run.
// rivet: verifies REQ-RELDRYRUN-001
#[test]
fn a_dry_run_saves_no_cache_a_release_restores() {
    let w = release();
    let mut caches = 0;
    for (id, job) in jobs(&w) {
        for step in job["steps"].as_vec().into_iter().flatten() {
            let uses = step["uses"].as_str().unwrap_or("");
            assert!(
                !(uses.starts_with("actions/cache@") || uses.starts_with("actions/cache/save@")),
                "job `{id}` uses {uses}, which saves a cache with no way to skip it in a \
                 dry run; use actions/cache/restore, or a cache with a save condition"
            );
            assert!(
                !step["run"].as_str().unwrap_or("").contains("sccache"),
                "job `{id}` runs sccache, whose remote cache a dry run would write"
            );
            if uses.starts_with("Swatinem/rust-cache@") {
                caches += 1;
                let save_if = match &step["with"]["save-if"] {
                    Yaml::String(s) => s.clone(),
                    Yaml::Boolean(b) => b.to_string(),
                    _ => String::new(),
                };
                assert!(
                    save_if.contains("!inputs.dry_run"),
                    "job `{id}`'s rust-cache saves in a dry run (save-if: `{save_if}`); \
                     a release would then restore objects built at the dry run's ref"
                );
            }
        }
    }
    assert!(
        caches > 0,
        "no rust-cache step found; the check above passed over nothing"
    );
}

/// A dry run executes the build scripts of whatever commit `ref` names, in a
/// job that shares this repository's cache scope with release runs, and code
/// running in a job can reach the job's cache token without any cache step.
/// So a dry run builds only reviewed code: a commit already on main. The
/// version guard refuses anything else, and every build job needs it.
// rivet: verifies REQ-RELDRYRUN-001
#[test]
fn a_dry_run_builds_only_a_commit_already_on_main() {
    let w = release();
    let guard = &w["jobs"]["version-guard"];
    let steps = guard["steps"].as_vec().expect("version-guard steps");
    let checkout = steps
        .iter()
        .find(|s| {
            s["uses"]
                .as_str()
                .unwrap_or("")
                .starts_with("actions/checkout")
        })
        .expect("version-guard checks out the source");
    assert_eq!(
        checkout["with"]["fetch-depth"].as_i64(),
        Some(0),
        "the ancestry check needs main's history"
    );
    let script: String = steps
        .iter()
        .filter_map(|s| s["run"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        script.contains("git merge-base --is-ancestor HEAD origin/main"),
        "version-guard must refuse a dry-run ref that is not an ancestor of main"
    );
    let needs = w["jobs"]["build-binaries"]["needs"].as_str().unwrap_or("");
    assert_eq!(
        needs, "version-guard",
        "build-binaries must wait for the guard"
    );
}
