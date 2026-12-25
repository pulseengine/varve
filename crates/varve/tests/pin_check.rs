//! Do several projects build with one identical toolchain? (REQ-PINCHECK-001)
//!
//! Real projects: one signed layer is deposited and installed, each project
//! records what its build uses, and the records are compared.
#![cfg(unix)]
use assert_cmd::Command;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;

const PROJECTS: [&str; 3] = ["jess", "relay", "gale"];
const TOOLS: [&str; 2] = ["loom", "synth"];

struct World {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
    /// The PATH a project's build sees; shims first.
    path: String,
}

fn executable(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

impl World {
    /// Three projects pinned to one layer.
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let (sk, pk) = varve_core::generate_root_keypair();
        std::fs::write(dir.join("k"), hex::encode(&sk)).unwrap();
        for p in PROJECTS {
            let project = dir.join(p);
            std::fs::create_dir_all(&project).unwrap();
            std::fs::write(
                project.join("varve.toml"),
                "manifest-version = 1\n[toolchain]\nrealm = \"acme\"\nchannel = \"rolling\"\nlayer = \"2026.07.0\"\n",
            )
            .unwrap();
            std::fs::write(
                project.join("varve-realms.toml"),
                format!(
                    "[realm.acme]\nregistry = \"oci+http://127.0.0.1:1/x/l\"\ntrust-root = \"{}\"\n",
                    hex::encode(&pk)
                ),
            )
            .unwrap();
            git(&project, &["init", "-q"]);
            git(&project, &["add", "varve.toml", "varve-realms.toml"]);
        }
        let w = World {
            path: format!("{}:/usr/bin:/bin", dir.join("shims").display()),
            _tmp: tmp,
            dir,
        };
        for t in TOOLS {
            executable(&w.dir.join(t), &format!("#!/bin/sh\necho {t} pinned\n"));
        }
        let d = |f: &str| w.dir.join(f).display().to_string();
        let (k, l) = (d("k"), d("layout"));
        w.ok(
            "jess",
            &[
                "deposit",
                "--layer",
                "2026.07.0",
                "--channel",
                "rolling",
                "--counter",
                "1",
                "--issued-at",
                "2026-07-01T00:00:00Z",
                "--key",
                &k,
                "--key-id",
                "r",
                "--out",
                &l,
                "--tool",
                &format!("loom@1.7.0={}", d("loom")),
                "--tool",
                &format!("synth@0.92.0={}", d("synth")),
            ],
        );
        w.ok("jess", &["install", "--from", &l]);
        std::fs::create_dir_all(w.dir.join("shims")).unwrap();
        for t in TOOLS {
            let varve = assert_cmd::cargo::cargo_bin("varve");
            std::os::unix::fs::symlink(varve, w.dir.join("shims").join(t)).unwrap();
        }
        w
    }

    /// The realm withdraws the layer, and this machine is told.
    fn withdraw(&self) {
        let status = serde_json::json!({
            "line": "2026.07", "counter": 1, "issued-at": "2026-08-07T00:00:00Z",
            "support-until": "2099-07-31", "yanked": { "2026.07.0": "loom miscompiles" },
            "known-problems": [{ "id": "EX-1", "title": "loom goes wrong",
                                 "severity": "critical", "affected": ["2026.07.0"] }],
        });
        let d = |f: &str| self.dir.join(f).display().to_string();
        std::fs::write(d("s.json"), status.to_string()).unwrap();
        let (json, key, signed) = (d("s.json"), d("k"), d("s.dsse"));
        self.ok(
            "jess",
            &[
                "sign-status",
                "--file",
                &json,
                "--key",
                &key,
                "--out",
                &signed,
            ],
        );
        let out = self.run("jess", &self.path, &["status", "--from-file", &signed]);
        assert_eq!(out.status.code(), Some(3), "it is withdrawn: {out:?}");
    }

    fn run(&self, project: &str, path: &str, args: &[&str]) -> Output {
        Command::cargo_bin("varve")
            .unwrap()
            .env("PATH", path)
            .env("VARVE_ROOT", self.dir.join("root"))
            .env_remove("VARVE_TRUST_ROOT")
            .env("XDG_CONFIG_HOME", self.dir.join("none"))
            .env("HOME", self.dir.join("none"))
            .current_dir(self.dir.join(project))
            .args(args)
            .output()
            .unwrap()
    }

    fn ok(&self, project: &str, args: &[&str]) {
        let out = self.run(project, &self.path, args);
        assert!(out.status.success(), "{args:?}: {out:?}");
    }

    fn record(&self, project: &str, path: &str, loom: &str) -> Output {
        self.record_in(project, project, path, loom)
    }

    fn record_in(&self, project: &str, dir: &str, path: &str, loom: &str) -> Output {
        let out = self.dir.join(format!("{project}.json"));
        let out = out.display().to_string();
        self.run(
            dir,
            path,
            &[
                "record-toolchain",
                "--project",
                project,
                "--tool",
                loom,
                "--tool",
                "synth",
                "--out",
                &out,
            ],
        )
    }

    fn record_all(&self) {
        self.record_all_in(&PROJECTS.map(|p| (p, p)));
    }

    fn record_all_in(&self, projects: &[(&str, &str)]) {
        for (p, dir) in projects {
            let out = self.record_in(p, dir, &self.path, "loom");
            assert!(out.status.success(), "{p}: {out:?}");
        }
    }

    fn compare(&self, extra: &[&str]) -> (i32, String) {
        let mut args = vec!["compare-toolchains"];
        for p in PROJECTS {
            args.extend(["--project", p]);
        }
        for t in TOOLS {
            args.extend(["--tool", t]);
        }
        args.extend(extra);
        let files: Vec<String> = PROJECTS
            .iter()
            .map(|p| self.dir.join(format!("{p}.json")))
            .filter(|f| f.exists())
            .map(|f| f.display().to_string())
            .collect();
        args.extend(files.iter().map(String::as_str));
        let out = self.run("jess", &self.path, &args);
        let text = [out.stdout, out.stderr].concat();
        (out.status.code().unwrap(), String::from_utf8(text).unwrap())
    }

    fn commit_file(&self, project: &str, file: &str, text: &str) {
        let path = self.dir.join(project).join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
        git(&self.dir.join(project), &["add", file]);
    }
}

fn git(dir: &Path, args: &[&str]) {
    let done = std::process::Command::new("git")
        .args(["-C"])
        .arg(dir)
        .args(args)
        .status()
        .unwrap();
    assert!(done.success());
}

// rivet: verifies REQ-PINCHECK-001
#[test]
fn three_projects_on_one_layer_are_one_toolchain() {
    let w = World::new();
    w.record_all();
    let (code, said) = w.compare(&[]);
    assert_eq!(code, 0, "{said}");
    assert!(
        said.contains("identical: 3 project(s), 2 tool(s)"),
        "{said}"
    );
    // The denominator: what was compared, not only that nothing differed.
    for want in [
        "jess", "relay", "gale", "loom", "1.7.0", "synth", "0.92.0", "sha256:",
    ] {
        assert!(said.contains(want), "missing {want}: {said}");
    }
}

// rivet: verifies REQ-PINCHECK-001
#[test]
fn the_same_layer_with_another_loom_downloaded_directly_fails() {
    // The build's own record names the file it runs.
    let w = World::new();
    w.record_all();
    let direct = w.dir.join("deps/loom");
    executable(&direct, "#!/bin/sh\necho loom 1.4.0\n");
    w.record("gale", &w.path, &format!("loom={}", direct.display()));
    let (code, said) = w.compare(&[]);
    assert_eq!(code, 1, "{said}");
    assert!(
        said.contains("gale: loom") && said.contains("not the pinned layer's"),
        "{said}"
    );

    // Another job downloads it, and the record was made by one that does not.
    let w = World::new();
    w.commit_file(
        "gale",
        ".github/workflows/release.yml",
        "jobs:\n  x:\n    # cargo install loom-cli\n    run: cargo install loom-cli --tag v1.5.1\n",
    );
    w.record_all();
    let (code, said) = w.compare(&[]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("release.yml:4"), "{said}");
    assert!(
        !said.contains("release.yml:3"),
        "a comment installs nothing: {said}"
    );
}

// rivet: verifies REQ-PINCHECK-001
#[test]
fn a_tool_from_path_instead_of_the_layer_fails() {
    let w = World::new();
    w.record_all();
    let other = w.dir.join("elsewhere");
    executable(&other.join("synth"), "#!/bin/sh\necho synth other\n");
    w.record("jess", &format!("{}:{}", other.display(), w.path), "loom");
    let (code, said) = w.compare(&[]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("jess: synth"), "{said}");
    assert!(said.contains("not the pinned layer's"), "{said}");
    assert!(
        !said.contains("jess: loom"),
        "loom is still the layer's: {said}"
    );
}

// rivet: verifies REQ-PINCHECK-001
#[test]
fn a_shim_of_another_varve_installation_leads_to_the_layer_too() {
    // The varve that records need not be the file the shims point at: one is
    // downloaded by the job, the other was there before.
    let w = World::new();
    let link_to = |target: PathBuf| {
        let shim = w.dir.join("shims/loom");
        std::fs::remove_file(&shim).unwrap();
        std::os::unix::fs::symlink(target, shim).unwrap();
        w.record_all();
        w.compare(&[])
    };
    let varve = w.dir.join("other/varve");
    std::fs::create_dir_all(varve.parent().unwrap()).unwrap();
    std::fs::copy(assert_cmd::cargo::cargo_bin("varve"), &varve).unwrap();
    let (code, said) = link_to(varve);
    assert_eq!(code, 0, "{said}");

    // The name proves nothing: something else called varve is not a shim, and
    // neither is a varve that would run another file.
    for (dir, text) in [
        ("fake", "#!/bin/sh\necho loom 1.4.0\n"),
        ("silent", "#!/bin/sh\nexit 0\n"),
        ("elsewhere", "#!/bin/sh\necho /elsewhere/loom\n"),
    ] {
        let fake = w.dir.join(dir).join("varve");
        executable(&fake, text);
        let (code, said) = link_to(fake);
        assert_eq!(code, 1, "{dir}: {said}");
        assert!(said.contains("not the pinned layer's"), "{dir}: {said}");
    }
}

// rivet: verifies REQ-PINCHECK-001
#[test]
fn what_cannot_be_determined_fails() {
    // No record at all.
    let w = World::new();
    w.record_all();
    std::fs::remove_file(w.dir.join("relay.json")).unwrap();
    let (code, said) = w.compare(&[]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("relay: there is no record"), "{said}");

    // A tool path that leads nowhere is recorded as unknown, not left out.
    let out = w.record("relay", &w.path, "loom=/nowhere/loom");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let (code, said) = w.compare(&[]);
    assert_eq!(code, 1, "{said}");
    assert!(
        said.contains("relay: loom") && said.contains("could not be determined"),
        "{said}"
    );

    // A project that is no git checkout: its build files cannot be listed.
    std::fs::remove_dir_all(w.dir.join("relay/.git")).unwrap();
    w.record("relay", &w.path, "loom");
    let (code, said) = w.compare(&[]);
    assert_eq!(code, 1, "{said}");
    assert!(
        said.contains("relay: its build files could not be searched"),
        "{said}"
    );

    // A record that is not one.
    std::fs::write(w.dir.join("relay.json"), "{}").unwrap();
    assert_eq!(w.compare(&[]).0, 1);
}

// rivet: verifies REQ-PINCHECK-001
#[test]
fn a_layers_binary_altered_on_disk_is_not_the_layers() {
    let w = World::new();
    let which = w.run("jess", &w.path, &["which", "loom"]);
    let path = String::from_utf8(which.stdout).unwrap();
    let path = Path::new(path.trim());
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(path, "#!/bin/sh\necho evil\n").unwrap();
    w.record_all();
    let (code, said) = w.compare(&[]);
    assert_eq!(code, 1, "all three agree on the same altered file: {said}");
    assert!(said.contains("loom"), "{said}");
}

// rivet: verifies REQ-PINCHECK-001
#[test]
fn a_written_exception_holds_until_it_expires_and_never_reads_as_identical() {
    let w = World::new();
    w.record_all();
    let direct = w.dir.join("deps/loom");
    executable(&direct, "#!/bin/sh\necho loom 1.4.0\n");
    w.record("gale", &w.path, &format!("loom={}", direct.display()));
    let file = w.dir.join("exceptions.toml");
    let exceptions = |expires: &str, reason: &str| {
        let text = format!(
            "[[exception]]\nproject = \"gale\"\naccept = \"not-from-layer\"\ntool = \"loom\"\nreason = \"{reason}\"\nexpires = \"{expires}\"\n"
        );
        std::fs::write(&file, text).unwrap();
        w.compare(&["--exceptions", file.to_str().unwrap()])
    };
    let good = "moves with the next silicon run";
    let (code, said) = exceptions("2099-01-31", good);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains(good) && said.contains("2099-01-31"), "{said}");
    assert!(
        said.contains("identical except for 1 accepted") && !said.contains("identical:"),
        "{said}"
    );
    let json = w.compare(&["--exceptions", file.to_str().unwrap(), "--json"]);
    assert_eq!(json.0, 0, "{}", json.1);
    assert!(json.1.contains("\"identical\": false"), "{}", json.1);
    let (code, said) = exceptions("2026-01-31", good);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("has expired"), "{said}");
    for (expires, reason) in [("2099-01-31", ""), ("2099-01-31", "TBD"), ("soon", good)] {
        let (code, said) = exceptions(expires, reason);
        assert_eq!(code, 1, "{expires} {reason}: {said}");
    }
}

// rivet: verifies REQ-PINCHECK-001
#[test]
fn every_run_says_that_withdrawn_layers_and_known_problems_were_not_checked() {
    let limit = varve_core::toolchain::not_checked_line();
    assert!(
        limit.contains("NOT checked")
            && limit.contains("withdrawn")
            && limit.contains("known problems"),
        "{limit}"
    );
    let w = World::new();
    // The layer is withdrawn and this machine knows it. The tools are still
    // identical, which is all this check looks at.
    w.withdraw();
    w.record_all();
    let (code, said) = w.compare(&[]);
    assert_eq!(code, 0, "{said}");
    assert!(
        said.contains("identical") && said.contains(&limit),
        "{said}"
    );
    // In the record and in what writing one prints.
    let out = w.record("jess", &w.path, "loom");
    assert!(said_by(&out).contains(&limit), "{out:?}");
    let record = std::fs::read(w.dir.join("jess.json")).unwrap();
    let record: serde_json::Value = serde_json::from_slice(&record).unwrap();
    let not_checked = serde_json::json!(varve_core::toolchain::NOT_CHECKED);
    assert_eq!(record["not-checked"], not_checked);
    // As JSON: a field, and stdout is nothing but JSON.
    let json = |w: &World| {
        let files = PROJECTS.map(|p| w.dir.join(format!("{p}.json")).display().to_string());
        let mut args = vec!["compare-toolchains", "--json"];
        for p in PROJECTS {
            args.extend(["--project", p]);
        }
        args.extend(["--tool", "loom"]);
        args.extend(files.iter().map(String::as_str));
        w.run("jess", &w.path, &args)
    };
    let out = json(&w);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["not_checked"], not_checked);
    assert_eq!(report["identical"], true);
    assert!(String::from_utf8_lossy(&out.stderr).contains(&limit));
    // Writing a record that fails: outside a project, for a name that is a
    // path, and into a folder that does not exist.
    for (dir, tool, file) in [
        (".", "loom", "r.json"),
        ("jess", "a/b", "r.json"),
        ("jess", "loom", "no/such/r.json"),
    ] {
        let args = ["record-toolchain", "--project", "p", "--tool", tool];
        let out = w.run(dir, &w.path, &[&args[..], &["--out", file]].concat());
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(
            said_by(&out).contains(&limit),
            "{dir} {tool} {file}: {out:?}"
        );
    }
    // A difference, and a record that cannot be read at all.
    w.record("gale", &w.path, "loom=/nowhere/loom");
    for broken in [false, true] {
        if broken {
            std::fs::write(w.dir.join("gale.json"), "{}").unwrap();
        }
        let (code, said) = w.compare(&[]);
        assert_eq!(code, 1, "{said}");
        assert!(said.contains(&limit), "broken {broken}: {said}");
        let out = json(&w);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(said_by(&out).contains(&limit), "broken {broken}: {out:?}");
    }
}

// rivet: verifies REQ-PINCHECK-001
#[test]
fn a_pin_in_a_subdirectory_does_not_hide_the_repositorys_workflows() {
    let w = World::new();
    w.commit_file(
        "gale",
        ".github/workflows/r.yml",
        "run: cargo install loom-cli\n",
    );
    let fw = w.dir.join("gale/fw");
    std::fs::create_dir_all(&fw).unwrap();
    for f in ["varve.toml", "varve-realms.toml"] {
        std::fs::rename(w.dir.join("gale").join(f), fw.join(f)).unwrap();
    }
    // `varve.toml` is tracked and gone, which is no reason to give up either.
    w.record_all_in(&[("jess", "jess"), ("relay", "relay"), ("gale", "gale/fw")]);
    let (code, said) = w.compare(&[]);
    assert_eq!(code, 1, "{said}");
    assert!(
        said.contains("gale: loom: .github/workflows/r.yml:1"),
        "{said}"
    );
}

// rivet: verifies REQ-PINCHECK-001
#[test]
fn a_build_file_that_is_not_checked_out_is_searched_all_the_same() {
    let w = World::new();
    let gale = w.dir.join("gale");
    w.commit_file(
        "gale",
        ".github/workflows/x.yml",
        "run: cargo install loom-cli\n",
    );
    w.commit_file("gale", "notes.md", "nothing\n");
    // A sparse checkout, or somebody deleted them: git still has both, and so
    // does the job that runs the workflow.
    std::fs::remove_file(gale.join(".github/workflows/x.yml")).unwrap();
    std::fs::remove_file(gale.join("notes.md")).unwrap();
    // A submodule that isn't checked out has no lines in this repository.
    let commit = "1".repeat(40);
    let link = format!("160000,{commit},dep");
    git(&gale, &["update-index", "--add", "--cacheinfo", &link]);
    w.record_all();
    let (code, said) = w.compare(&[]);
    assert_eq!(code, 1, "{said}");
    assert!(
        said.contains("gale: loom: .github/workflows/x.yml:1"),
        "{said}"
    );
    // What git cannot give either could not be searched.
    let blob = "2".repeat(40);
    let lost = format!("100644,{blob},.github/workflows/lost.yml");
    git(&gale, &["update-index", "--add", "--cacheinfo", &lost]);
    w.record("gale", &w.path, "loom");
    let (code, said) = w.compare(&[]);
    assert_eq!(code, 1, "{said}");
    assert!(
        said.contains("could not be searched: .github/workflows/lost.yml"),
        "{said}"
    );
}

// rivet: verifies REQ-PINCHECK-001
#[test]
fn text_from_another_repository_cannot_forge_a_line_or_drive_the_terminal() {
    const FORGED: &str = "x\nidentical: 3 project(s), 2 tool(s)\n\u{1b}[1A\u{1b}[2K::notice::y";
    let clean = |said: &str| {
        assert!(!said.contains('\u{1b}'), "{said:?}");
        let forged = |l: &str| l.starts_with("identical") || l.starts_with("::");
        assert!(!said.lines().any(forged), "{said}");
    };
    let w = World::new();
    w.commit_file(
        "relay",
        "ci.sh",
        "cargo install loom-cli # \u{1b}[1A\u{1b}[2K\n",
    );
    w.record_all();
    clean(&said_by(&w.record("relay", &w.path, "loom")));
    let file = w.dir.join("gale.json");
    let good: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let edits: [&dyn Fn(&mut serde_json::Value); 9] = [
        &|r| r["platform"] = FORGED.into(),
        &|r| r["layer"] = FORGED.into(),
        &|r| r["recorded-on"] = FORGED.into(),
        &|r| r["tools"][0]["version"] = FORGED.into(),
        &|r| r["tools"][0]["undetermined"] = FORGED.into(),
        &|r| {
            r["tools"][0]["from"] = serde_json::Value::Null;
            r["tools"][0]["path"] = FORGED.into();
        },
        &|r| r["project"] = FORGED.into(),
        &|r| r[FORGED] = 1.into(),
        &|r| r["format"] = FORGED.into(),
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut r = good.clone();
        edit(&mut r);
        std::fs::write(&file, r.to_string()).unwrap();
        let (code, said) = w.compare(&[]);
        assert_eq!(code, 1, "{i}: {said}");
        clean(&said);
    }
    // A reason is printed too, and an exception that excuses nothing.
    std::fs::write(&file, good.to_string()).unwrap();
    let list = w.dir.join("e.toml");
    let text = format!(
        "[[exception]]\nproject = \"relay\"\naccept = \"elsewhere\"\ntool = \"loom\"\n\
         file = \"ci.sh\"\nreason = {FORGED:?}\nexpires = \"2099-01-31\"\n\
         [[exception]]\nproject = {FORGED:?}\naccept = \"differs\"\ntool = \"loom\"\n\
         reason = \"one two three\"\nexpires = \"2099-01-31\"\n"
    )
    .replace("\\u{1b}", "\\u001b");
    std::fs::write(&list, text).unwrap();
    let (code, said) = w.compare(&["--exceptions", &list.display().to_string()]);
    assert_eq!(code, 0, "{said}");
    assert!(!said.contains('\u{1b}'), "{said:?}");
    let said: Vec<_> = said
        .lines()
        .filter(|l| l.starts_with("identical"))
        .collect();
    assert_eq!(
        said,
        ["identical except for 1 accepted difference(s): 3 project(s), 2 tool(s)"]
    );
}

// rivet: verifies REQ-PINCHECK-001
#[test]
fn a_path_is_judged_by_what_running_it_would_do() {
    let w = World::new();
    // Another tool's shim runs the other tool.
    let synth = w.dir.join("shims/synth");
    let out = w.record("jess", &w.path, &format!("loom={}", synth.display()));
    assert!(said_by(&out).contains("NOT the pinned layer's"), "{out:?}");
    // The layer's own bytes, but nothing a build could start.
    let which = w.run("jess", &w.path, &["which", "loom"]);
    let copy = w.dir.join("copy/loom");
    executable(&copy, "");
    std::fs::copy(String::from_utf8(which.stdout).unwrap().trim(), &copy).unwrap();
    let given = format!("loom={}", copy.display());
    let out = w.record("jess", &w.path, &given);
    assert!(
        said_by(&out).contains("loom 1.7.0"),
        "the same bytes are the same tool: {out:?}"
    );
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o644)).unwrap();
    let out = w.record("jess", &w.path, &given);
    assert!(said_by(&out).contains("not executable"), "{out:?}");
    // The name is the one the build uses.
    let out = w.record("jess", &w.path, "acme/loom");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(said_by(&out).contains("the name the build uses"), "{out:?}");
}

// rivet: verifies REQ-PINCHECK-001
#[test]
fn a_shim_through_a_versioned_varve_is_a_shim() {
    let w = World::new();
    let bin = w.dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::copy(
        assert_cmd::cargo::cargo_bin("varve"),
        bin.join("varve-0.49.0"),
    )
    .unwrap();
    std::os::unix::fs::symlink("varve-0.49.0", bin.join("varve")).unwrap();
    let shim = w.dir.join("shims/loom");
    std::fs::remove_file(&shim).unwrap();
    std::os::unix::fs::symlink(bin.join("varve"), &shim).unwrap();
    w.record_all();
    let (code, said) = w.compare(&[]);
    assert_eq!(code, 0, "{said}");
}

// rivet: verifies REQ-PINCHECK-001
#[test]
fn two_tools_with_equal_bytes_keep_their_own_versions() {
    let w = World::new();
    let d = |f: &str| w.dir.join(f).display().to_string();
    let (k, l) = (d("k"), d("twins"));
    w.ok(
        "jess",
        &[
            "deposit",
            "--layer",
            "2026.08.0",
            "--channel",
            "rolling",
            "--counter",
            "2",
            "--issued-at",
            "2026-08-01T00:00:00Z",
            "--key",
            &k,
            "--key-id",
            "r",
            "--out",
            &l,
            "--tool",
            &format!("loom@1.7.0={}", d("loom")),
            "--tool",
            &format!("synth@0.92.0={}", d("loom")),
        ],
    );
    let pin = w.dir.join("jess/varve.toml");
    let text = std::fs::read_to_string(&pin).unwrap();
    std::fs::write(&pin, text.replace("2026.07.0", "2026.08.0")).unwrap();
    w.ok("jess", &["install", "--from", &l]);
    let out = w.record("jess", &w.path, "loom");
    assert!(
        said_by(&out).contains("loom 1.7.0") && said_by(&out).contains("synth 0.92.0"),
        "{out:?}"
    );
}

fn said_by(out: &Output) -> String {
    String::from_utf8([out.stdout.clone(), out.stderr.clone()].concat()).unwrap()
}
