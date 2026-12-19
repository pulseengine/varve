//! Every HTTP agent varve builds comes from `net.rs` (REQ-PQCTLS-001).
//!
//! The handshake test in `net.rs` proves what that module's agent negotiates.
//! It says nothing about a caller that builds its own: an agent made from
//! ureq's defaults works, passes every other test and offers X25519 alone.

use std::path::{Path, PathBuf};

/// The ways ureq makes a request or an agent without `net.rs`.
const BYPASSES: [&str; 13] = [
    "new_with_defaults",
    "Agent::config_builder",
    "Agent::default",
    "Config::builder",
    "Config::default",
    "ureq::agent(",
    "ureq::get(",
    "ureq::post(",
    "ureq::put(",
    "ureq::head(",
    "ureq::delete(",
    "ureq::request(",
    "ureq::run(",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

// rivet: verifies REQ-PQCTLS-001
#[test]
fn no_source_file_builds_an_http_agent_outside_net() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&crates).unwrap() {
        let src = entry.unwrap().path().join("src");
        if src.is_dir() {
            rust_files(&src, &mut files);
        }
    }
    let mut callers = 0;
    for file in &files {
        if file.ends_with("varve-core/src/net.rs") {
            continue;
        }
        let text = std::fs::read_to_string(file).unwrap();
        callers += text.matches("net::agent_builder()").count();
        for (n, line) in text.lines().enumerate() {
            if let Some(b) = BYPASSES.iter().find(|b| line.contains(**b)) {
                panic!(
                    "{}:{}: `{b}` builds an HTTP client without net::agent_builder(), so it \
                     offers no post-quantum key exchange",
                    file.display(),
                    n + 1
                );
            }
        }
    }
    // The registry agent and both self-update agents. Fewer means the scan
    // above is reading the wrong tree, or a client moved somewhere unseen.
    assert!(
        callers >= 3,
        "found {callers} callers in {} files",
        files.len()
    );
}
