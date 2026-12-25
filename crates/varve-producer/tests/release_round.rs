//! No release without a full mutation round on its content (REQ-MUTATE-004).
//!
//! `tools/release/round-check.sh` asks GitHub; here a stand-in for `gh` gives
//! the answers, so each reason to stop is seen to stop. The workflows are read
//! for the order: the check comes before anything is built or published.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use yaml_rust2::{Yaml, YamlLoader};

const HEAD: &str = "1111111111111111111111111111111111111111";
const GATE: &str = "trust-critical gate";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A repository whose ci.yml has two shards, and the answers GitHub gives.
struct World {
    dir: tempfile::TempDir,
    commit: String,
}

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

impl World {
    /// Everything as it is after a normal merge.
    fn new() -> World {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        write(
            d.join("repo/.github/workflows/ci.yml"),
            "matrix:\n          - shard: core (a)\n          - shard: producer\n",
        );
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
                .args(["-c", "commit.gpgsign=false"])
                .args(args)
                .current_dir(d.join("repo"))
                .output()
                .expect("git runs");
            assert!(out.status.success(), "{out:?}");
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        git(&["init", "-q"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "x"]);
        let commit = git(&["rev-parse", "HEAD"]);
        // The question picks the file; no file is no answer.
        write(
            d.join("bin/gh"),
            "#!/bin/sh\n[ \"$1\" = api ] || exit 9\nshift\n\
             [ \"$1\" = --paginate ] && shift\n\
             f=\"$ANSWERS/$(echo \"${1%%\\?*}\" | tr / _)\"\n\
             [ -f \"$f\" ] || { echo 'gh: no answer' >&2; exit 1; }\ncat \"$f\"\n",
        );
        std::fs::set_permissions(d.join("bin/gh"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let w = World { dir, commit };
        w.answer("rules_branches_main", "true\n");
        w.answer(&format!("commits_{}", w.commit), "tree-a\n");
        w.answer(&format!("commits_{}_pulls", w.commit), &format!("{HEAD}\n"));
        w.answer(&format!("commits_{HEAD}"), "tree-a\n");
        w.checks(HEAD, &[(7, "success", &["core (a)", "producer", GATE])]);
        // The push to main ran the gate without shards.
        w.checks(&w.commit, &[(8, "success", &[GATE])]);
        w
    }

    fn file(&self, question: &str) -> PathBuf {
        self.dir
            .path()
            .join("answers")
            .join(format!("repos_o_r_{question}"))
    }

    fn answer(&self, question: &str, text: &str) {
        write(self.file(question), text);
    }

    fn checks(&self, commit: &str, runs: &[(u32, &str, &[&str])]) {
        let mut text = String::new();
        for (suite, conclusion, names) in runs {
            for name in *names {
                text += &format!("{suite} {conclusion} cargo mutants ({name})\n");
            }
        }
        self.answer(&format!("commits_{commit}_check-runs"), &text);
    }

    fn run(&self) -> (bool, String) {
        let d = self.dir.path();
        let path = format!(
            "{}:{}",
            d.join("bin").display(),
            std::env::var("PATH").unwrap()
        );
        let out = Command::new("bash")
            .arg(root().join("tools/release/round-check.sh"))
            .arg(&self.commit)
            .current_dir(d.join("repo"))
            .env("PATH", path)
            .env("GH_REPO", "o/r")
            .env("ANSWERS", d.join("answers"))
            .output()
            .expect("bash runs");
        let said = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        (out.status.success(), said)
    }

    fn stops(&self, reason: &str) {
        let (passed, said) = self.run();
        assert!(!passed, "it passed: {said}");
        assert!(said.contains("no release: "), "{said}");
        assert!(said.contains(reason), "expected {reason:?} in: {said}");
    }
}

// rivet: verifies REQ-MUTATE-004
#[test]
fn a_round_on_the_same_content_passes() {
    let (passed, said) = World::new().run();
    assert!(passed, "{said}");
    assert!(said.contains("2 shards and the gate"), "{said}");

    // A cancelled run beside a complete one changes nothing.
    let w = World::new();
    w.checks(
        HEAD,
        &[
            (6, "cancelled", &["core (a)", "producer", GATE]),
            (7, "success", &["core (a)", "producer", GATE]),
        ],
    );
    assert!(w.run().0);

    // Started by hand on the commit itself, with no pull request behind it.
    let w = World::new();
    w.answer(&format!("commits_{}_pulls", w.commit), "");
    w.checks(
        &w.commit,
        &[
            (8, "success", &[GATE]),
            (9, "success", &["core (a)", "producer", GATE]),
        ],
    );
    let (passed, said) = w.run();
    assert!(passed, "{said}");
}

// rivet: verifies REQ-MUTATE-004
#[test]
fn after_a_merge_of_documents_a_round_by_hand_on_that_commit_passes() {
    // The pull request has the same content, and its shards were skipped.
    let w = World::new();
    w.checks(
        HEAD,
        &[(7, "skipped", &["core (a)"]), (7, "success", &[GATE])],
    );
    w.stops("not green");
    w.checks(
        &w.commit,
        &[
            (8, "success", &[GATE]),
            (9, "success", &["core (a)", "producer", GATE]),
        ],
    );
    let (passed, said) = w.run();
    assert!(passed, "{said}");
    assert!(
        said.contains(&format!("full round on {}", w.commit)),
        "{said}"
    );
    // On a newer commit it is a round for that one, not for this.
    w.checks(&w.commit, &[(8, "success", &[GATE])]);
    w.stops("not green");
}

// rivet: verifies REQ-MUTATE-004
#[test]
fn every_reason_to_stop_stops() {
    let w = World::new();
    w.answer(&format!("commits_{HEAD}"), "tree-b\n");
    w.stops("cargo mutants (core (a))' is not green");
    assert!(w.run().1.contains("has other content"));

    let w = World::new();
    w.checks(HEAD, &[(7, "success", &["core (a)", GATE])]);
    w.stops("not green");

    let w = World::new();
    w.checks(
        HEAD,
        &[
            (7, "success", &["core (a)", GATE]),
            (7, "failure", &["producer"]),
        ],
    );
    w.stops("not green");

    // Two halves of a round in two runs are not a round.
    let w = World::new();
    w.checks(
        HEAD,
        &[
            (6, "success", &["core (a)", GATE]),
            (7, "success", &["producer", GATE]),
        ],
    );
    w.stops("not green");

    // Without the gate behind them the shards are not enough.
    let w = World::new();
    w.checks(HEAD, &[(7, "success", &["core (a)", "producer"])]);
    w.stops("not green");

    let w = World::new();
    w.answer(&format!("commits_{}_pulls", w.commit), "");
    w.stops("not green");
    w.answer(&format!("commits_{}_check-runs", w.commit), "");
    w.stops("no merged pull request and no round started by hand");

    for answer in ["false\n", ""] {
        let w = World::new();
        w.answer("rules_branches_main", answer);
        w.stops("not up to date");
    }
}

// rivet: verifies REQ-MUTATE-004
#[test]
fn no_answer_from_github_stops() {
    let w = World::new();
    let questions = [
        "rules_branches_main".to_string(),
        format!("commits_{}", w.commit),
        format!("commits_{}_pulls", w.commit),
        format!("commits_{HEAD}"),
        format!("commits_{HEAD}_check-runs"),
    ];
    for question in questions {
        let kept = std::fs::read(w.file(&question)).unwrap();
        std::fs::remove_file(w.file(&question)).unwrap();
        w.stops("could not");
        std::fs::write(w.file(&question), kept).unwrap();
    }
    assert!(w.run().0, "the answers are back");
    // A tree that came back empty is no answer either.
    w.answer(&format!("commits_{}", w.commit), "");
    w.answer(&format!("commits_{HEAD}"), "");
    w.stops("names no tree");
}

fn jobs(name: &str) -> Yaml {
    let text = std::fs::read_to_string(root().join(".github/workflows").join(name)).unwrap();
    YamlLoader::load_from_str(&text).unwrap().remove(0)["jobs"].clone()
}

fn check_step(job: &Yaml) -> usize {
    let steps = job["steps"].as_vec().expect("steps");
    let at: Vec<usize> = (0..steps.len())
        .filter(|&i| {
            steps[i]["run"].as_str().map(str::trim)
                == Some(r#"tools/release/round-check.sh "$(git rev-parse HEAD)""#)
        })
        .collect();
    assert_eq!(at.len(), 1, "one round check in the job");
    let step = &steps[at[0]];
    assert!(step["if"].is_badvalue() && step["continue-on-error"].is_badvalue());
    at[0]
}

fn needs(job: &Yaml) -> Vec<String> {
    match &job["needs"] {
        Yaml::String(s) => vec![s.clone()],
        Yaml::Array(a) => a
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    }
}

/// GitHub adds success() to an `if:` without a status function, so a job
/// whose `needs:` failed, was cancelled or was skipped does not run.
fn runs_after_a_failure(job: &Yaml) -> bool {
    let cond = format!("{:?}", job["if"]);
    ["always()", "cancelled()", "failure()"]
        .iter()
        .any(|f| cond.contains(f))
}

fn grants(job: &Yaml) -> Vec<String> {
    let map = job["permissions"].as_hash().cloned().unwrap_or_default();
    map.iter()
        .map(|(k, v)| format!("{}: {}", k.as_str().unwrap(), v.as_str().unwrap()))
        .collect()
}

const ASKING: [&str; 3] = ["contents: read", "checks: read", "pull-requests: read"];

// rivet: verifies REQ-MUTATE-004
#[test]
fn nothing_is_built_or_published_unless_the_check_succeeded() {
    for (file, guard, reports) in [
        // The one job that runs after a failure files an issue about it.
        (
            "release.yml",
            "version-guard",
            &["report-install-script"][..],
        ),
        ("publish-crates.yml", "round", &[][..]),
    ] {
        let all = jobs(file);
        check_step(&all[guard]);
        assert!(
            all[guard]["if"].is_badvalue(),
            "{file}: the check always runs"
        );
        for (id, job) in all.as_hash().unwrap() {
            let id = id.as_str().unwrap();
            // Follow `needs:` up; every other job must reach the guard.
            let mut open = vec![id.to_string()];
            let mut seen = Vec::new();
            while let Some(job) = open.pop() {
                open.extend(needs(&all[job.as_str()]));
                seen.push(job);
            }
            assert!(
                seen.iter().any(|j| j == guard),
                "{file}: {id} does not wait for {guard}"
            );
            assert_eq!(
                runs_after_a_failure(job),
                reports.contains(&id),
                "{file}: {id} may run though the check did not succeed"
            );
        }
    }
}

// rivet: verifies REQ-MUTATE-004
#[test]
fn only_the_job_that_asks_may_read_checks_and_pull_requests() {
    for (file, guard) in [
        ("release.yml", "version-guard"),
        ("publish-crates.yml", "round"),
    ] {
        for (id, job) in jobs(file).as_hash().unwrap() {
            let id = id.as_str().unwrap();
            let has = grants(job);
            if id == guard {
                assert_eq!(has, ASKING, "{file}: {id}");
            } else {
                for right in &ASKING[1..] {
                    assert!(!has.iter().any(|g| g == right), "{file}: {id} has {right}");
                }
            }
        }
    }
    let publish = jobs("publish-crates.yml");
    assert_eq!(
        grants(&publish["publish"]),
        ["id-token: write", "contents: read"]
    );
}
