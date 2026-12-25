//! The mutation round runs on the pull request and is not repeated on main
//! (REQ-MUTATE-004). GitHub counts a skipped job as passed, so `mutants-gate`
//! decides which skip is meant. Its script is executed here, not only read.

use std::path::Path;
use std::process::Command;
use yaml_rust2::{Yaml, YamlLoader};

fn ci() -> Yaml {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/ci.yml");
    let text =
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()));
    YamlLoader::load_from_str(&text)
        .expect("ci.yml parses")
        .remove(0)
}

const EVENTS: [&str; 5] = [
    "pull_request",
    "push",
    "merge_group",
    "workflow_dispatch",
    "",
];
const RESULTS: [&str; 5] = ["success", "failure", "cancelled", "skipped", ""];
const CODES: [&str; 3] = ["true", "false", ""];

// rivet: verifies REQ-MUTATE-004
#[test]
fn exactly_two_skips_pass_without_a_round() {
    let doc = ci();
    let step = &doc["jobs"]["mutants-gate"]["steps"][0];
    let env = &step["env"];
    assert_eq!(env["EVENT"].as_str(), Some("${{ github.event_name }}"));
    assert_eq!(env["RESULT"].as_str(), Some("${{ needs.mutants.result }}"));
    assert_eq!(
        env["CODE"].as_str(),
        Some("${{ needs.changes.outputs.code }}")
    );
    let script = step["run"].as_str().expect("the gate runs a script");
    let mut table = String::new();
    let mut wrong = Vec::new();
    for event in EVENTS {
        for result in RESULTS {
            for code in CODES {
                let out = Command::new("bash")
                    .args(["-e", "-c", script])
                    .env("EVENT", event)
                    .env("RESULT", result)
                    .env("CODE", code)
                    .output()
                    .expect("bash runs");
                let said = String::from_utf8_lossy(&out.stdout);
                // A round started by hand is evidence for a tag: never a skip.
                let docs_only = result == "skipped"
                    && code == "false"
                    && ["pull_request", "merge_group"].contains(&event);
                let on_main = result == "skipped" && event == "push";
                let green = out.status.success();
                table += &format!("{event:18}{result:11}{code:7}{green}\n");
                if green != (result == "success" || docs_only || on_main) {
                    wrong.push(format!("event={event:?} result={result:?} code={code:?}"));
                }
                // Each skip that passes says which one it is.
                assert_eq!(said.contains("docs-only change"), docs_only, "{said}");
                assert_eq!(said.contains("not repeated on main"), on_main, "{said}");
            }
        }
    }
    println!("{table}");
    assert!(wrong.is_empty(), "wrong verdict for {wrong:#?}\n{table}");
}

// rivet: verifies REQ-MUTATE-004
#[test]
fn the_round_runs_everywhere_but_on_a_push_to_main() {
    let doc = ci();
    let shards = &doc["jobs"]["mutants"];
    assert_eq!(
        shards["if"].as_str(),
        Some(
            "${{ !cancelled() && github.event_name != 'push' && \
             needs.changes.outputs.code != 'false' }}"
        )
    );
    assert_eq!(shards["strategy"]["max-parallel"].as_i64(), Some(4));
    assert_eq!(shards["strategy"]["fail-fast"].as_bool(), Some(false));
    // `push` means main and nothing else, and a round can be started by hand.
    let push = &doc["on"]["push"];
    assert_eq!(push["branches"].as_vec().map(Vec::len), Some(1));
    assert_eq!(push["branches"][0].as_str(), Some("main"));
    assert!(push["tags"].is_badvalue());
    let on = doc["on"].as_hash().expect("triggers");
    assert!(on.contains_key(&Yaml::String("workflow_dispatch".into())));
    // The gate itself always runs and sees both jobs.
    let gate = &doc["jobs"]["mutants-gate"];
    assert_eq!(gate["if"].as_str(), Some("always()"));
    let needs: Vec<_> = gate["needs"]
        .as_vec()
        .expect("needs")
        .iter()
        .filter_map(Yaml::as_str)
        .collect();
    assert_eq!(needs, ["changes", "mutants"]);
}
