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
    if let Some(all) = job["permissions"].as_str() {
        if all != "read-all" {
            return Some(format!("permissions: {all}"));
        }
    }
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

/// Whether an `if:` is false in every dry run: `!inputs.dry_run` must be one
/// of its top-level `&&` terms. An expression with `||` is refused outright,
/// because `always() || !inputs.dry_run` contains the term and runs anyway.
fn excludes_dry_run(cond: &str) -> bool {
    let c = cond.trim();
    let c = c
        .strip_prefix("${{")
        .and_then(|c| c.strip_suffix("}}"))
        .unwrap_or(c);
    !c.contains("||") && c.split("&&").any(|term| term.trim() == "!inputs.dry_run")
}

// rivet: verifies REQ-RELDRYRUN-001
#[test]
fn a_condition_that_only_mentions_the_dry_run_does_not_exclude_it() {
    assert!(excludes_dry_run("${{ !inputs.dry_run }}"));
    assert!(excludes_dry_run("${{ always() && !inputs.dry_run }}"));
    assert!(!excludes_dry_run("${{ always() || !inputs.dry_run }}"));
    assert!(!excludes_dry_run("${{ !(!inputs.dry_run) }}"));
    assert!(!excludes_dry_run("${{ inputs.dry_run }}"));
    assert!(!excludes_dry_run(""));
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
    // A job with no permissions of its own inherits these, so a write here
    // would reach a job the loop below has no reason to flag.
    let top = w["permissions"]
        .as_hash()
        .expect("release.yml sets top-level permissions as a map");
    for (k, v) in top {
        assert_ne!(v.as_str(), Some("write"), "top-level permission {k:?}");
    }
    let mut guarded = Vec::new();
    for (id, job) in jobs(&w) {
        let Some(why) = can_write_sign_or_publish(&job) else {
            continue;
        };
        let cond = condition(&job);
        assert!(
            excludes_dry_run(&cond),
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
        // The build takes the guard's commit, not inputs.ref a second time: a
        // branch that moved in between would be built without being checked.
        let dry_ref = if id == "version-guard" {
            "inputs.ref"
        } else {
            "needs.version-guard.outputs.sha"
        };
        assert_eq!(
            checkout["with"]["ref"].as_str().unwrap_or(""),
            format!("${{{{ inputs.dry_run && {dry_ref} || inputs.tag || github.ref }}}}"),
            "`{id}` checks out the wrong commit in a dry run"
        );
    }
    assert_eq!(
        w["jobs"]["version-guard"]["outputs"]["sha"].as_str(),
        Some("${{ steps.guard.outputs.sha }}"),
        "version-guard must hand the commit it checked to the build jobs"
    );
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
                    excludes_dry_run(&save_if),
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
    let needs = w["jobs"]["build-binaries"]["needs"].as_str().unwrap_or("");
    assert_eq!(
        needs, "version-guard",
        "build-binaries must wait for the guard"
    );
}

/// The guard step's own script, run by bash in a scratch repository.
#[cfg(unix)]
mod guard_script {
    use super::*;
    use std::path::Path;
    use std::process::{Command, Output};

    fn git(repo: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .output()
            .expect("git runs");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    /// A repository whose remote-tracking main is one commit, with a second
    /// commit on top that main does not have. Returns (main, unreviewed).
    fn repo(dir: &Path) -> (String, String) {
        git(dir, &["init", "-q", "-b", "work"]);
        std::fs::write(dir.join("Cargo.toml"), "version = \"1.2.3\"\n").unwrap();
        git(dir, &["add", "Cargo.toml"]);
        git(dir, &["commit", "-q", "-m", "reviewed"]);
        let main = git(dir, &["rev-parse", "HEAD"]);
        git(dir, &["update-ref", "refs/remotes/origin/main", &main]);
        git(dir, &["commit", "-q", "--allow-empty", "-m", "unreviewed"]);
        (main, git(dir, &["rev-parse", "HEAD"]))
    }

    /// Run the step and return its output and what it wrote to GITHUB_OUTPUT.
    fn run(dir: &Path, dry_run: &str, dry_ref: &str, tag: &str) -> (Output, String) {
        let w = release();
        let step = w["jobs"]["version-guard"]["steps"]
            .as_vec()
            .expect("steps")
            .iter()
            .find(|s| s["id"].as_str() == Some("guard"))
            .expect("version-guard has a step with id guard")
            .clone();
        let written = dir.join(".git/step-output");
        std::fs::write(&written, "").unwrap();
        let out = Command::new("bash")
            .args(["-c", step["run"].as_str().expect("script")])
            .current_dir(dir)
            .env("INPUT_TAG", tag)
            .env("DRY_RUN", dry_run)
            .env("DRY_REF", dry_ref)
            .env("GITHUB_REF", "refs/tags/v1.2.3")
            .env("GITHUB_OUTPUT", &written)
            .output()
            .expect("bash runs");
        (out, std::fs::read_to_string(&written).unwrap())
    }

    // rivet: verifies REQ-RELDRYRUN-001
    #[test]
    fn a_commit_on_main_passes_and_is_the_one_handed_on() {
        let d = tempfile::tempdir().unwrap();
        let (main, _) = repo(d.path());
        git(d.path(), &["checkout", "-q", "--detach", &main]);
        let (out, written) = run(d.path(), "true", "main", "v1.2.3");
        assert!(out.status.success(), "{out:?}");
        assert_eq!(written, format!("sha={main}\n"));
    }

    // rivet: verifies REQ-RELDRYRUN-001
    #[test]
    fn a_commit_not_on_main_is_refused_whatever_else_is_called_origin_main() {
        let d = tempfile::tempdir().unwrap();
        let (_, unreviewed) = repo(d.path());
        for shadow in ["", "refs/tags/origin/main", "refs/heads/origin/main"] {
            if !shadow.is_empty() {
                git(d.path(), &["update-ref", shadow, &unreviewed]);
            }
            let (out, written) = run(d.path(), "true", "topic", "v1.2.3");
            assert_eq!(out.status.code(), Some(1), "shadow `{shadow}`: {out:?}");
            assert!(
                String::from_utf8_lossy(&out.stdout).contains("is not on main"),
                "refused for another reason: {out:?}"
            );
            assert_eq!(written, "", "a refused commit must not be handed on");
            if !shadow.is_empty() {
                git(d.path(), &["update-ref", "-d", shadow]);
            }
        }
    }

    // rivet: verifies REQ-RELDRYRUN-001
    #[test]
    fn a_dry_run_needs_a_ref_and_the_version_it_names() {
        let d = tempfile::tempdir().unwrap();
        let (main, _) = repo(d.path());
        git(d.path(), &["checkout", "-q", "--detach", &main]);
        assert_eq!(run(d.path(), "true", "", "v1.2.3").0.status.code(), Some(1));
        assert_eq!(
            run(d.path(), "true", "main", "v9.9.9").0.status.code(),
            Some(1)
        );
    }

    /// A tag push has empty dispatch inputs, and the tag need not be on main.
    // rivet: verifies REQ-RELDRYRUN-001
    #[test]
    fn a_tag_push_is_not_held_to_the_dry_run_rules() {
        let d = tempfile::tempdir().unwrap();
        repo(d.path());
        let (out, _) = run(d.path(), "", "", "");
        assert!(out.status.success(), "{out:?}");
    }
}
