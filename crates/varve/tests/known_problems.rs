//! What a person on a layer with a known problem is told (REQ-KPSHOW-001).
//!
//! Every scenario goes the whole way: a layer is deposited, a line-status is
//! signed and attached, and the project installs from that layout.
use assert_cmd::Command;
use serde_json::{Value, json};
use std::path::PathBuf;

const HIGH: &str = "EX-1";
const MEDIUM: &str = "EX-2";
const OTHER_LAYER: &str = "EX-3";

struct World {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
    key: PathBuf,
    trust: PathBuf,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let project = dir.join("project");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            project.join("varve.toml"),
            "manifest-version = 1\n\n[toolchain]\nchannel = \"rolling\"\nlayer = \"2026.07.0\"\n",
        )
        .unwrap();
        let (sk, pk) = varve_core::generate_root_keypair();
        let (key, trust) = (dir.join("root.key"), dir.join("root.pub"));
        std::fs::write(&key, hex::encode(&sk)).unwrap();
        std::fs::write(&trust, hex::encode(&pk)).unwrap();
        World {
            _tmp: tmp,
            dir,
            key,
            trust,
        }
    }

    fn varve(&self) -> Command {
        let mut cmd = Command::cargo_bin("varve").unwrap();
        self.hermetic(&mut cmd);
        cmd
    }

    fn hermetic(&self, cmd: &mut Command) {
        cmd.env("PATH", "/usr/bin:/bin")
            .env("VARVE_ROOT", self.dir.join("varve-root"))
            .env("VARVE_TRUST_ROOT", &self.trust)
            .env("XDG_CONFIG_HOME", self.dir.join("none"))
            .env("HOME", self.dir.join("none"))
            .current_dir(self.dir.join("project"));
    }

    /// Sign `doc`; the caller judges the result.
    fn sign(&self, doc: &Value) -> std::process::Output {
        let file = self.dir.join("status.json");
        std::fs::write(&file, doc.to_string()).unwrap();
        self.varve()
            .args(["sign-status", "--file"])
            .arg(&file)
            .arg("--key")
            .arg(&self.key)
            .arg("--out")
            .arg(self.dir.join("status.dsse.json"))
            .output()
            .unwrap()
    }

    /// Deposit 2026.07.0 with one runnable tool, attach `doc`, install.
    fn install(&self, doc: &Value) -> std::process::Output {
        let tool = self.dir.join("synth-bin");
        std::fs::write(&tool, "#!/bin/sh\necho tool-output\nexit 7\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let layout = self.dir.join("layout");
        self.varve()
            .args(["deposit", "--layer", "2026.07.0", "--channel", "rolling"])
            .args(["--counter", "1", "--issued-at", "2026-07-01T00:00:00Z"])
            .arg("--key")
            .arg(&self.key)
            .args(["--key-id", "varve-root-1", "--out"])
            .arg(&layout)
            .arg("--tool")
            .arg(format!("synth@0.45.0={}", tool.display()))
            .assert()
            .success();
        let signed = self.sign(doc);
        assert!(signed.status.success(), "{signed:?}");
        self.varve()
            .args(["attach-status", "--layout"])
            .arg(&layout)
            .arg("--status")
            .arg(self.dir.join("status.dsse.json"))
            .assert()
            .success();
        let out = self
            .varve()
            .args(["install", "--from"])
            .arg(&layout)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        out
    }
}

fn problem(id: &str, severity: &str, layer: &str) -> Value {
    json!({
        "id": id,
        "title": format!("tool < 1.7.0: {id} goes wrong (fixed in tool 1.7.0)"),
        "severity": severity,
        "affected": [layer],
    })
}

fn doc(problems: Vec<Value>) -> Value {
    json!({
        "line": "2026.07",
        "counter": 2,
        "issued-at": "2026-08-07T00:00:00Z",
        "support-until": "2099-07-31",
        "known-problems": problems,
    })
}

/// A medium problem listed BEFORE the high one, and one of another layer.
fn usual() -> Value {
    let mut high = problem(HIGH, "high", "2026.07.0");
    high["detection"] = json!("Affected only if the input has more than one memory.");
    high["workaround"] = json!("Move to a layer with tool 1.7.0.");
    doc(vec![
        problem(MEDIUM, "medium", "2026.07.0"),
        high,
        problem(OTHER_LAYER, "critical", "2026.07.1"),
    ])
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

// rivet: verifies REQ-KPSHOW-001
#[test]
fn status_names_each_known_problem_with_severity_condition_and_workaround() {
    let w = World::new();
    w.install(&usual());
    let out = w.varve().arg("status").output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let s = text(&out.stdout);
    assert!(
        s.contains("known problems found: 2, 1 with workarounds")
            && s.contains("data on this machine from 2026-08-07T00:00:00Z"),
        "{s}"
    );
    for want in [
        "[high] EX-1: tool < 1.7.0: EX-1 goes wrong (fixed in tool 1.7.0)",
        "condition: Affected only if the input has more than one memory.",
        "workaround: Move to a layer with tool 1.7.0.",
        "[medium] EX-2: tool < 1.7.0: EX-2 goes wrong (fixed in tool 1.7.0)",
    ] {
        assert!(s.contains(want), "missing {want:?} in:\n{s}");
    }
    assert!(
        s.find("EX-1:") < s.find("EX-2:"),
        "most severe first, whatever the document's order:\n{s}"
    );
    assert!(!s.contains(OTHER_LAYER), "not this layer's problem:\n{s}");
}

// rivet: verifies REQ-KPSHOW-001
#[test]
fn status_json_carries_the_problems_beside_the_count() {
    let w = World::new();
    w.install(&usual());
    let out = w.varve().args(["status", "--json"]).output().unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["known_problems"], 2, "the count keeps its meaning");
    let ps = v["problems"].as_array().expect("`problems` is an array");
    assert_eq!(ps.len(), 2);
    assert_eq!(ps[0]["id"], HIGH);
    assert_eq!(ps[0]["severity"], "high");
    assert_eq!(
        ps[0]["detection"],
        "Affected only if the input has more than one memory."
    );
    assert_eq!(ps[0]["workaround"], "Move to a layer with tool 1.7.0.");
    assert!(ps[1]["workaround"].is_null(), "absent, and said so");
}

// rivet: verifies REQ-KPSHOW-001
#[test]
fn a_notice_cannot_drive_the_terminal_or_forge_a_line() {
    let w = World::new();
    let mut p = problem(HIGH, "high", "2026.07.0");
    let nasty = "bad\u{1b}[2J\r\n  not yanked\u{202e}\u{2066}\u{200b}\u{e0041}";
    p["title"] = json!(nasty);
    let mut d = doc(vec![p]);
    d["yanked"] = json!({ "2026.07.0": nasty });
    w.install(&d);
    let s = text(&w.varve().arg("status").output().unwrap().stdout);
    for c in [
        '\u{1b}',
        '\r',
        '\u{202e}',
        '\u{2066}',
        '\u{200b}',
        '\u{e0041}',
    ] {
        assert!(!s.contains(c), "{c:?} in {s:?}");
    }
    assert!(s.contains("YANKED: bad"), "{s}");
    assert!(!s.contains("\n  not yanked"), "{s}");
}

// rivet: verifies REQ-KPSHOW-001
#[test]
fn a_layer_that_is_not_yanked_is_so_by_dated_data_on_this_machine() {
    let w = World::new();
    let d = doc(vec![]);
    let day = d["issued-at"].as_str().unwrap().to_string();
    w.install(&d);
    let s = text(&w.varve().arg("status").output().unwrap().stdout);
    let want = format!("  not yanked in the data on this machine from {day}\n");
    assert!(s.contains(&want), "{s}");
}

// rivet: verifies REQ-KPSHOW-001
#[test]
fn a_support_window_cannot_drive_the_terminal_or_forge_a_line() {
    // `sign-status` reads only the date before the `T`; the rest is anything.
    let w = World::new();
    let mut d = doc(vec![]);
    d["support-until"] = json!("2099-01-01T\u{1b}[2J\r\n  forged\u{202e}");
    w.install(&d);
    let s = text(&w.varve().arg("status").output().unwrap().stdout);
    assert!(s.contains("forged"), "{s:?}");
    for c in ['\u{1b}', '\r', '\u{202e}'] {
        assert!(!s.contains(c), "{c:?} in {s:?}");
    }
    assert!(!s.contains("\n  forged"), "{s:?}");
}

// rivet: verifies REQ-KPSHOW-001
#[test]
fn even_a_critical_problem_does_not_change_the_exit_code() {
    let w = World::new();
    w.install(&doc(vec![problem(HIGH, "critical", "2026.07.0")]));
    let out = w.varve().args(["status", "--json"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["exit_code"], 0);
    assert_eq!(v["problems"][0]["severity"], "critical");
}

// rivet: verifies REQ-KPSHOW-001
#[test]
fn none_found_names_its_day_and_unknown_is_never_none() {
    let w = World::new();
    w.install(&doc(vec![problem(OTHER_LAYER, "critical", "2026.07.1")]));
    let out = w.varve().arg("status").output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let s = text(&out.stdout);
    assert!(
        s.contains("known problems: none found in the data on this machine from 2026-08-07"),
        "{s}"
    );
    assert!(!s.to_lowercase().contains("no known problems"), "{s}");

    // The data is damaged, and then it is not there at all.
    let mut kept = Vec::new();
    let mut dirs = vec![w.dir.join("varve-root")];
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.ends_with("line-status/2026.07.dsse.json") {
                kept.push(path);
            }
        }
    }
    let [kept] = kept.as_slice() else {
        panic!("one status file: {kept:?}")
    };
    for damaged in [true, false] {
        if damaged {
            std::fs::write(kept, "{").unwrap();
        } else {
            std::fs::remove_file(kept).unwrap();
        }
        for args in [vec!["status"], vec!["status", "--json"]] {
            let out = w.varve().args(&args).output().unwrap();
            assert_eq!(out.status.code(), Some(1), "{damaged} {args:?}: {out:?}");
            let all = text(&[out.stdout, out.stderr].concat());
            assert!(all.contains("unknown"), "{damaged} {args:?}: {all}");
            assert!(!all.contains("none found"), "{damaged} {args:?}: {all}");
            assert!(!all.contains("not yanked"), "{damaged} {args:?}: {all}");
        }
    }
}

// rivet: verifies REQ-KPSHOW-001
#[test]
fn a_reader_that_stops_early_does_not_change_the_exit_code() {
    let w = World::new();
    let mut d = usual();
    d["yanked"] = json!({ "2026.07.0": "miscompiles" });
    w.install(&d);
    for args in [vec!["status"], vec!["status", "--json"]] {
        let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin("varve"));
        cmd.args(&args)
            .env("PATH", "/usr/bin:/bin")
            .env("VARVE_ROOT", w.dir.join("varve-root"))
            .env("VARVE_TRUST_ROOT", &w.trust)
            .env("XDG_CONFIG_HOME", w.dir.join("none"))
            .env("HOME", w.dir.join("none"))
            .current_dir(w.dir.join("project"));
        // The reading end is closed before varve starts.
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = cmd.stdout(writer).output().unwrap();
        assert_eq!(out.status.code(), Some(3), "{args:?}: {out:?}");
        assert!(out.stderr.is_empty(), "{args:?}: {out:?}");
    }
}

// rivet: verifies REQ-KPSHOW-001
#[test]
fn signing_a_warning_points_at_a_line_that_runs_into_the_next() {
    let w = World::new();
    let mut p = problem(HIGH, "high", "2026.07.0");
    p["detection"] =
        json!("critical for 1.x: https://example.com/a\nOnly with --fast.\nhigh for 2.x");
    let signed = w.sign(&doc(vec![p.clone()]));
    assert!(signed.status.success(), "it is a warning: {signed:?}");
    let said = text(&signed.stderr);
    assert!(
        said.contains("EX-1") && said.contains("https://example.com/a"),
        "{said}"
    );
    assert!(!said.contains("Only with --fast"), "{said}");
    p["detection"] = json!("Critical for 1.x.\nHigh for 2.x.");
    let signed = w.sign(&doc(vec![p]));
    assert!(!text(&signed.stderr).contains("does not end"), "{signed:?}");
}
