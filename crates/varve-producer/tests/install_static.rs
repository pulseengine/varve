//! Which build `install.sh` puts on a Linux host (varve#443). The script runs
//! whole, as a stranger runs it, on a PATH whose `uname` says Linux and whose
//! downloader serves a made-up release.
#![cfg(unix)]

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Serves `$FIX/<asset>`, and fails for an asset that is not there.
const DOWNLOADER: &str = r#"#!/bin/sh
while [ "$#" -gt 0 ]; do
  case "$1" in -o|-O) dest="$2"; shift ;; https://*) url="$1" ;; esac
  shift
done
echo "${url##*/}" >> "$FIX/asked"
cp "$FIX/${url##*/}" "$dest" 2>/dev/null || exit 22
"#;

struct Ran {
    ok: bool,
    said: String,
    asked: Vec<String>,
    /// What the installed `varve --version` prints.
    installed: Option<String>,
}

fn executable(path: &Path, body: &str) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn find(tool: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .chain(["/usr/bin", "/bin", "/usr/sbin", "/sbin"].map(PathBuf::from))
        .map(|d| d.join(tool))
        .find(|p| p.is_file())
}

/// Install v9.9.9 on `machine`. The release has an archive for each of
/// `targets`, whose varve prints its own target; `altered` was changed after
/// the sums were written.
fn install(machine: &str, downloader: &str, targets: &[&str], altered: Option<&str>) -> Ran {
    let tmp = tempfile::tempdir().unwrap();
    let (bin, fix) = (tmp.path().join("bin"), tmp.path().join("fix"));
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&fix).unwrap();
    for tool in "sh awk cat chmod cp cut grep gzip head id mkdir mktemp mv rm sed tar tr".split(' ')
    {
        let real = find(tool).unwrap_or_else(|| panic!("no {tool} on this host"));
        symlink(real, bin.join(tool)).unwrap();
    }
    for tool in ["sha256sum", "shasum"] {
        if let Some(real) = find(tool) {
            symlink(real, bin.join(tool)).unwrap();
        }
    }
    executable(
        &bin.join("uname"),
        &format!("#!/bin/sh\n[ \"$1\" = -s ] && echo Linux || echo {machine}\n"),
    );
    executable(&bin.join(downloader), DOWNLOADER);
    let mut sums = String::new();
    for target in targets {
        let archive = format!("varve-v9.9.9-{target}.tar.gz");
        executable(
            &tmp.path().join("varve"),
            &format!("#!/bin/sh\necho {target}\n"),
        );
        let packed = Command::new("tar")
            .args(["-czf", fix.join(&archive).to_str().unwrap(), "-C"])
            .arg(tmp.path())
            .arg("varve")
            .status();
        assert!(packed.unwrap().success());
        let bytes = std::fs::read(fix.join(&archive)).unwrap();
        let digest = varve_core::manifest_digest(&bytes);
        sums += &format!("{}  ./{archive}\n", digest.trim_start_matches("sha256:"));
        if altered == Some(target) {
            std::fs::write(fix.join(&archive), [&bytes[..], b"x"].concat()).unwrap();
        }
    }
    std::fs::write(fix.join("SHA256SUMS.txt"), sums).unwrap();
    let out = Command::new(bin.join("sh"))
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../install.sh"))
        .args(["--version", "v9.9.9"])
        .env_clear()
        .env("PATH", &bin)
        .env("HOME", tmp.path())
        .env("FIX", &fix)
        .env("VARVE_ALLOW_ROOT", "1")
        .env("VARVE_INSTALL_DIR", tmp.path().join("inst"))
        .output()
        .unwrap();
    let varve = tmp.path().join("inst/varve");
    let installed = varve.exists().then(|| {
        let out = Command::new(&varve).output().unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    });
    Ran {
        ok: out.status.success(),
        said: String::from_utf8([out.stdout, out.stderr].concat()).unwrap(),
        asked: std::fs::read_to_string(fix.join("asked"))
            .unwrap_or_default()
            .lines()
            .map(String::from)
            .collect(),
        installed,
    }
}

const ALL: [&str; 5] = [
    "aarch64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-musl",
    "x86_64-unknown-linux-musl",
];

// rivet: verifies REQ-INSTALLGLIBC-001
#[test]
fn linux_gets_the_build_that_needs_no_glibc() {
    for (machine, arch) in [
        ("x86_64", "x86_64"),
        ("amd64", "x86_64"),
        ("aarch64", "aarch64"),
        ("arm64", "aarch64"),
    ] {
        for downloader in ["curl", "wget"] {
            let r = install(machine, downloader, &ALL, None);
            assert!(r.ok, "{machine} {downloader}: {}", r.said);
            let want = format!("{arch}-unknown-linux-musl");
            assert_eq!(r.installed.as_deref(), Some(want.as_str()), "{}", r.said);
            let archive = format!("varve-v9.9.9-{want}.tar.gz");
            assert_eq!(r.asked, ["SHA256SUMS.txt", &archive], "{}", r.said);
        }
    }
}

// rivet: verifies REQ-INSTALLGLIBC-001
#[test]
fn a_release_from_before_the_static_build_still_installs() {
    let r = install("x86_64", "curl", &ALL[..3], None);
    assert!(r.ok, "{}", r.said);
    assert_eq!(r.installed.as_deref(), Some("x86_64-unknown-linux-gnu"));
    // No build for this machine is a refusal, never the other machine's.
    let r = install("x86_64", "curl", &[ALL[0], ALL[1], ALL[3]], None);
    assert!(!r.ok && r.installed.is_none(), "{}", r.said);
    assert!(r.said.contains("has no entry for"), "{}", r.said);
}

// rivet: verifies REQ-INSTALLGLIBC-001
#[test]
fn an_altered_static_build_is_refused_and_not_replaced_by_the_other() {
    let r = install("x86_64", "curl", &ALL, Some("x86_64-unknown-linux-musl"));
    assert!(!r.ok && r.installed.is_none(), "{}", r.said);
    assert!(r.said.contains("checksum mismatch"), "{}", r.said);
    assert_eq!(r.asked.len(), 2, "{:?}", r.asked);
}
