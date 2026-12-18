//! The five required fuzz checks share one build, and none of them passes
//! without fuzzing (REQ-FUZZBUILD-001).
//!
//! `fuzz.yml` builds every target once and hands the binaries to the five
//! `cargo fuzz (...)` jobs. That puts a `needs:` in front of five required
//! checks, and GitHub counts a SKIPPED required check as passed: a build
//! failure would skip all five and leave the pull request mergeable with
//! nothing fuzzed. So the jobs run whatever the build did, and their first
//! step is what turns them red. That step, the planted-crash step and the
//! fuzzing script are executed here, not only read.

use std::path::{Path, PathBuf};
use std::process::Command;
use yaml_rust2::{Yaml, YamlLoader};

const TARGETS: [&str; 5] = ["layer_id", "manifest", "dsse_verify", "pin", "realms"];
const NIGHTLY_ON_MAIN: &str = "github.event_name == 'schedule' && github.ref == 'refs/heads/main'";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fuzz() -> Yaml {
    let p = root().join(".github/workflows/fuzz.yml");
    let text =
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()));
    YamlLoader::load_from_str(&text)
        .expect("fuzz.yml parses")
        .remove(0)
}

fn steps(job: &Yaml) -> Vec<Yaml> {
    job["steps"].as_vec().expect("the job has steps").clone()
}

fn run_of(job: &Yaml, name: &str) -> String {
    steps(job)
        .iter()
        .find(|s| s["name"].as_str() == Some(name))
        .and_then(|s| s["run"].as_str().map(str::to_string))
        .unwrap_or_else(|| panic!("no run step named {name:?}"))
}

fn bash(script: &str, dir: &Path, env: &[(&str, &str)]) -> std::process::Output {
    Command::new("bash")
        .args(["-e", "-c", script])
        .current_dir(dir)
        .envs(env.iter().copied())
        .output()
        .expect("bash runs")
}

// rivet: verifies REQ-FUZZBUILD-001
#[test]
fn a_fuzz_check_is_red_unless_the_build_succeeded() {
    let w = fuzz();
    let job = &w["jobs"]["fuzz"];
    assert_eq!(job["needs"].as_str(), Some("build"));
    assert_eq!(
        job["if"].as_str(),
        Some("always()"),
        "without always() a failed build SKIPS the five required checks, and a \
         skipped required check lets the pull request merge"
    );
    let first = &steps(job)[0];
    assert_eq!(
        first["env"]["BUILD"].as_str(),
        Some("${{ needs.build.result }}"),
        "the first step must read the build's result"
    );
    assert!(first["if"].is_badvalue(), "the first step is unconditional");
    let script = first["run"].as_str().expect("the first step is a script");
    let tmp = tempfile::tempdir().unwrap();
    for (result, ok) in [
        ("success", true),
        ("failure", false),
        ("cancelled", false),
        ("skipped", false),
        ("", false),
    ] {
        let out = bash(script, tmp.path(), &[("BUILD", result), ("TARGET", "pin")]);
        assert_eq!(out.status.success(), ok, "build result {result:?}");
    }
}

// rivet: verifies REQ-FUZZBUILD-001
#[test]
fn the_five_required_checks_keep_their_names_and_each_fuzzes_its_own_target() {
    let w = fuzz();
    let job = &w["jobs"]["fuzz"];
    assert_eq!(
        job["name"].as_str(),
        Some("cargo fuzz (${{ matrix.target }})"),
        "branch protection requires these names"
    );
    let matrix: Vec<_> = job["strategy"]["matrix"]["target"]
        .as_vec()
        .expect("a target list")
        .iter()
        .filter_map(Yaml::as_str)
        .collect();
    assert_eq!(matrix, TARGETS);
    assert_eq!(
        job["env"]["TARGET"].as_str(),
        Some("${{ matrix.target }}"),
        "the scripts read $TARGET"
    );

    let build = run_of(&w["jobs"]["build"], "Build every target");
    let manifest = std::fs::read_to_string(root().join("fuzz/Cargo.toml")).unwrap();
    for t in TARGETS.into_iter().chain(["planted_crash"]) {
        assert!(
            build
                .split_whitespace()
                .any(|w| w.trim_end_matches(';') == t),
            "the build job does not hand over {t}"
        );
        assert!(
            manifest.contains(&format!("name = \"{t}\"")),
            "fuzz/Cargo.toml has no bin {t}"
        );
    }

    let run = steps(job)
        .into_iter()
        .find(|s| s["name"].as_str() == Some(FUZZING))
        .expect("the fuzzing step");
    assert!(run["if"].is_badvalue(), "the fuzzing step is unconditional");
    assert!(run["continue-on-error"].is_badvalue());
}

const PLANTED: &str = "A planted crash is found and reported";
const FUZZING: &str = "Run ${{ matrix.target }}";

/// A fuzzer that finds nothing, and one that reports a crash as libFuzzer does.
const CLEAN: &str = "#!/bin/bash\necho \"$@\" > args\n";
const CRASHES: &str = "#!/bin/bash\necho \"$@\" > args\n\
     touch \"${1#-artifact_prefix=}crash-0123\"\nexit 77\n";
/// Fails without finding anything, like a fuzzer that cannot start.
const BROKEN: &str = "#!/bin/bash\nexit 1\n";

/// A checkout after the download step: the script, and a stand-in for each
/// binary. Not executable on purpose, because an artifact loses the mode.
/// Returns the digests the build job would have handed over.
fn checkout(d: &Path, bins: &[(&str, &str)]) -> String {
    std::fs::create_dir_all(d.join("tools/ci")).unwrap();
    std::fs::copy(
        root().join("tools/ci/fuzz-target.sh"),
        d.join("tools/ci/fuzz-target.sh"),
    )
    .unwrap();
    std::fs::create_dir_all(d.join("fuzz-bin")).unwrap();
    for (name, body) in bins {
        std::fs::write(d.join("fuzz-bin").join(name), body).unwrap();
    }
    let out = bash("cd fuzz-bin && sha256sum -- *", d, &[]);
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn fuzz_step(d: &Path, step: &str, sums: &str) -> std::process::Output {
    let script = run_of(&fuzz()["jobs"]["fuzz"], step);
    bash(
        &script,
        d,
        &[("TARGET", "pin"), ("SECS", "60"), ("FUZZ_SUMS", sums)],
    )
}

// rivet: verifies REQ-FUZZBUILD-001
#[test]
fn the_fuzzing_step_runs_its_target_on_every_corpus_and_fails_when_it_crashes() {
    for (body, ok) in [(CLEAN, true), (CRASHES, false), (BROKEN, false)] {
        let tmp = tempfile::tempdir().unwrap();
        let sums = checkout(tmp.path(), &[("pin", body), ("realms", CLEAN)]);
        let out = fuzz_step(tmp.path(), FUZZING, &sums);
        assert_eq!(out.status.success(), ok, "{body}: {out:?}");
        if body == BROKEN {
            continue;
        }
        let args = std::fs::read_to_string(tmp.path().join("args")).expect("the target ran");
        assert_eq!(
            args.trim(),
            "-artifact_prefix=fuzz/artifacts/pin/ -max_total_time=60 -rss_limit_mb=4096 \
             fuzz/corpus-new/pin fuzz/corpus/pin fuzz/corpus-found",
            "new inputs go to the first directory; the committed corpus is read"
        );
    }
}

// rivet: verifies REQ-FUZZBUILD-001
#[test]
fn a_binary_this_run_did_not_build_is_never_run() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let sums = checkout(d, &[("pin", CLEAN), ("realms", CLEAN)]);
    let pin = sums.lines().find(|l| l.ends_with("  pin")).unwrap();
    let only_realms = sums.replace(pin, "");
    let twice = format!("{sums}{pin}\n");
    for (why, s) in [
        ("no digests at all", ""),
        ("no digest for this target", only_realms.as_str()),
        ("two digests for this target", twice.as_str()),
    ] {
        let out = fuzz_step(d, FUZZING, s);
        assert!(!out.status.success(), "{why}: {out:?}");
        assert!(!d.join("args").exists(), "{why}: the binary ran");
    }
    std::fs::write(d.join("fuzz-bin/pin"), format!("{CLEAN}# foreign\n")).unwrap();
    let out = fuzz_step(d, FUZZING, &sums);
    assert!(!out.status.success(), "a replaced binary: {out:?}");
    assert!(!d.join("args").exists(), "a replaced binary ran");

    let w = fuzz();
    assert_eq!(
        w["jobs"]["fuzz"]["env"]["FUZZ_SUMS"].as_str(),
        Some("${{ needs.build.outputs.sums }}"),
        "the digests come from the build job, not from the artifact they check"
    );
    assert_eq!(
        w["jobs"]["build"]["outputs"]["sums"].as_str(),
        Some("${{ steps.build.outputs.sums }}")
    );
}

// rivet: verifies REQ-FUZZBUILD-001
#[test]
fn a_check_that_cannot_report_a_crash_is_red_before_it_fuzzes() {
    for (body, ok) in [(CRASHES, true), (CLEAN, false), (BROKEN, false)] {
        let tmp = tempfile::tempdir().unwrap();
        let sums = checkout(tmp.path(), &[("planted_crash", body)]);
        let out = fuzz_step(tmp.path(), PLANTED, &sums);
        assert_eq!(out.status.success(), ok, "{body}: {out:?}");
        assert!(
            !ok || !tmp.path().join("fuzz/artifacts/planted_crash").exists(),
            "the planted crash must not be uploaded as a finding"
        );
    }
    let job = &fuzz()["jobs"]["fuzz"];
    let at = |n: &str| {
        steps(job)
            .iter()
            .position(|s| s["name"].as_str() == Some(n))
            .unwrap_or_else(|| panic!("no step {n:?}"))
    };
    assert!(at(PLANTED) < at(FUZZING));
    let planted = &steps(job)[at(PLANTED)];
    assert!(planted["if"].is_badvalue() && planted["continue-on-error"].is_badvalue());
}

// rivet: verifies REQ-FUZZBUILD-001
#[test]
fn the_checks_fuzz_this_attempts_build() {
    let w = fuzz();
    assert_eq!(
        w["jobs"]["build"]["outputs"]["artifact-id"].as_str(),
        Some("${{ steps.upload.outputs.artifact-id }}")
    );
    let download = steps(&w["jobs"]["fuzz"])
        .into_iter()
        .find(|s| {
            s["uses"]
                .as_str()
                .is_some_and(|u| u.starts_with("actions/download-artifact@"))
        })
        .expect("the checks fetch the build");
    assert_eq!(
        download["with"]["artifact-ids"].as_str(),
        Some("${{ needs.build.outputs.artifact-id }}"),
        "fetched by name, a re-run can get an earlier attempt's file (#402)"
    );
}

/// The steps of `w` that can write the Actions cache without being limited to
/// the nightly run on main.
fn unguarded_cache_writes(w: &Yaml) -> Vec<String> {
    let mut bad = Vec::new();
    for (id, job) in w["jobs"].as_hash().expect("jobs") {
        for step in steps(job) {
            let uses = step["uses"].as_str().unwrap_or("");
            let action = uses.split('@').next().unwrap_or("");
            let reads_only = action == "actions/cache/restore";
            if action.contains("cache")
                && !reads_only
                && step["if"].as_str() != Some(NIGHTLY_ON_MAIN)
            {
                bad.push(format!("{}: {uses}", id.as_str().unwrap_or("?")));
            }
        }
    }
    bad
}

// rivet: verifies REQ-FUZZBUILD-001
#[test]
fn only_the_nightly_run_on_main_writes_the_saved_corpus() {
    let w = fuzz();
    assert_eq!(unguarded_cache_writes(&w), Vec::<String>::new());
    let saves = steps(&w["jobs"]["fuzz"])
        .iter()
        .filter(|s| {
            s["uses"]
                .as_str()
                .is_some_and(|u| u.starts_with("actions/cache/save@"))
        })
        .count();
    assert_eq!(saves, 1, "the nightly run keeps what it found");

    for (uses, cond) in [
        ("actions/cache/save@x", ""),
        ("actions/cache@x", ""),
        ("Swatinem/rust-cache@x", ""),
        ("actions/cache/save@x", "    if: always()\n"),
    ] {
        let text = format!("jobs:\n  j:\n    steps:\n    - uses: {uses}\n  {cond}");
        let w = YamlLoader::load_from_str(&text).unwrap().remove(0);
        assert_eq!(unguarded_cache_writes(&w).len(), 1, "{text}");
    }
}

// rivet: verifies REQ-FUZZBUILD-001
#[test]
fn the_saved_corpus_is_bounded_and_keeps_the_smallest_inputs() {
    let w = fuzz();
    let script = run_of(
        &w["jobs"]["fuzz"],
        "Reduce the corpus to the inputs that add coverage",
    );
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    for p in [
        "fuzz-bin",
        "fuzz/corpus/pin",
        "fuzz/corpus-found",
        "fuzz/corpus-new/pin",
    ] {
        std::fs::create_dir_all(d.join(p)).unwrap();
    }
    std::fs::write(d.join("fuzz/corpus-found/stale"), "x").unwrap();
    // Stands in for `-merge=1 OUT IN...`: 5,002 one-byte inputs and one large.
    let bin = d.join("fuzz-bin/pin");
    std::fs::write(
        &bin,
        "#!/bin/bash\n[ \"$1\" = -merge=1 ] || exit 9\necho \"${@:2}\" > args\n\
         for i in $(seq 5002); do printf x > \"$2/i$i\"; done\nprintf 'large input' > \"$2/large\"\n",
    )
    .unwrap();
    assert!(
        Command::new("chmod")
            .arg("+x")
            .arg(&bin)
            .status()
            .unwrap()
            .success()
    );
    let out = bash(&script, d, &[("TARGET", "pin")]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        std::fs::read_to_string(d.join("args")).unwrap().trim(),
        "fuzz/corpus-min fuzz/corpus/pin fuzz/corpus-found fuzz/corpus-new/pin"
    );
    let kept: Vec<_> = std::fs::read_dir(d.join("fuzz/corpus-found"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(kept.len(), 5000);
    assert!(
        !kept.contains(&"large".to_string()),
        "the largest goes first"
    );
    assert!(!kept.contains(&"stale".to_string()), "replaced, not merged");
}
