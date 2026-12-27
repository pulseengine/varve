//! Do several projects build with ONE toolchain? (REQ-PINCHECK-001)
//!
//! Comparing the layers their pins name does not answer it. A project can pin
//! a layer and run another binary: one downloaded by its workflow, or one
//! that happens to be on PATH. So each project's build RECORDS which binary
//! every named tool really is, by hash, and the records are compared.
//!
//! A record says what one job saw. For the jobs that write none it also lists
//! the lines of the project's build files that fetch one of the tools from
//! elsewhere. Whatever cannot be determined counts against the project: an
//! unknown must never read as agreement.
//!
//! What this does not defend against: a record is not signed, so it catches
//! drift, not a project that sets out to deceive. And it compares binaries
//! only: whether a layer was withdrawn or has known problems is not looked at,
//! which every output says ([`NOT_CHECKED`]).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// The record's version; another one is refused, not guessed at.
pub const FORMAT: u32 = 1;

/// What no answer of this check covers, for every output it gives.
pub const NOT_CHECKED: &[&str] = &[
    "whether a layer was withdrawn",
    "whether a layer has known problems",
];

/// The same as one line for people.
pub fn not_checked_line() -> String {
    format!("NOT checked: {}", NOT_CHECKED.join(", "))
}

/// Stands for "the project", where a finding is not about one tool.
pub const WHOLE: &str = "*";

/// Bazel modules that bring their own pinned copy of the tools, invisible to
/// the project's varve pin.
const TOOL_CARRIERS: &[&str] = &["rules_wasm_component"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Record {
    pub format: u32,
    pub project: String,
    /// The commit the build ran on, where git could say.
    pub commit: Option<String>,
    /// `YYYY-MM-DD`.
    pub recorded_on: String,
    pub platform: String,
    /// The pinned layer and its digest.
    pub layer: String,
    pub layer_digest: String,
    pub tools: Vec<UsedTool>,
    /// Build-file lines that fetch a tool from outside the layer. `None`:
    /// the files could not be searched, and `search_error` says why.
    pub outside_installs: Option<Vec<OutsideInstall>>,
    pub search_error: Option<String>,
    /// [`NOT_CHECKED`], for whoever reads the file alone.
    pub not_checked: Vec<String>,
}

/// One tool, as the build found it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct UsedTool {
    pub tool: String,
    pub path: Option<String>,
    /// `sha256:<hex>` of the file at `path`.
    pub sha256: Option<String>,
    pub version: Option<String>,
    /// The verified layer that signs exactly these bytes for this tool.
    /// `None`: it is not the layer's.
    pub from: Option<Source>,
    /// Why nothing above could be filled in.
    pub undetermined: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Source {
    pub realm: String,
    pub layer: String,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct OutsideInstall {
    pub tool: String,
    pub file: String,
    pub line: usize,
    pub text: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ToolchainError {
    #[error("not a toolchain record: {0}")]
    Record(String),
    #[error("record format {0} is not one this varve reads (it reads {FORMAT})")]
    Format(u64),
    #[error("exceptions: {0}")]
    Exceptions(String),
}

impl Record {
    pub fn parse(bytes: &[u8]) -> Result<Self, ToolchainError> {
        // The version first, so a newer record says so instead of failing on
        // a field this varve does not know.
        // The error repeats text of the file, which comes from someone else.
        let refuse = |e: serde_json::Error| ToolchainError::Record(crate::one_line(&e.to_string()));
        let value: serde_json::Value = serde_json::from_slice(bytes).map_err(refuse)?;
        match value["format"].as_u64() {
            Some(f) if f == u64::from(FORMAT) => {}
            Some(f) => return Err(ToolchainError::Format(f)),
            None => return Err(ToolchainError::Record("it states no format".into())),
        }
        serde_json::from_value(value).map_err(refuse)
    }
}

/// What kind of thing a finding is. An exception accepts exactly one kind, so
/// that a reason written for one fact never covers another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// Another binary than the others use.
    Differs,
    /// It runs a binary no layer signed.
    NotFromLayer,
    /// A build file fetches the tool itself.
    Elsewhere,
    /// Something is unknown: no record, an old one, a tool not determined.
    Undetermined,
    /// The comparison itself was asked for wrongly.
    Question,
}

impl Kind {
    /// May somebody accept it in writing? Not an unknown: there would be
    /// nothing to have reasoned about.
    fn acceptable(self) -> bool {
        match self {
            Kind::Differs | Kind::NotFromLayer | Kind::Elsewhere => true,
            Kind::Undetermined | Kind::Question => false,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Differs => "differs",
            Kind::NotFromLayer => "not-from-layer",
            Kind::Elsewhere => "elsewhere",
            Kind::Undetermined => "undetermined",
            Kind::Question => "question",
        }
    }
}

/// A finding somebody accepted, in writing and for a limited time.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    pub project: String,
    pub accept: Kind,
    /// The tool, or `*` for a finding about the project as a whole.
    pub tool: String,
    /// For `elsewhere`: the build file.
    #[serde(default)]
    pub file: Option<String>,
    pub reason: String,
    /// The last day it holds, `YYYY-MM-DD`.
    pub expires: String,
}

impl Exception {
    fn covers(&self, f: &Finding) -> bool {
        self.project == f.project
            && self.accept == f.kind
            && self.tool == f.tool
            && self.file == f.file
    }

    fn describe(&self) -> String {
        format!(
            "{} / {} / {}{}",
            self.project,
            self.accept.name(),
            self.tool,
            self.file
                .as_ref()
                .map_or(String::new(), |w| format!(" / {w}"))
        )
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExceptionsFile {
    #[serde(default)]
    exception: Vec<Exception>,
}

pub fn parse_exceptions(text: &str) -> Result<Vec<Exception>, ToolchainError> {
    let file: ExceptionsFile =
        toml::from_str(text).map_err(|e| ToolchainError::Exceptions(e.to_string()))?;
    for e in &file.exception {
        let refuse = |why: String| {
            Err(ToolchainError::Exceptions(format!(
                "{}: {why}",
                e.describe()
            )))
        };
        if !e.accept.acceptable() {
            return refuse("this cannot be accepted, only resolved".into());
        }
        if e.file.is_some() != (e.accept == Kind::Elsewhere) {
            return refuse("`file` belongs to `elsewhere`, and is required there".into());
        }
        if e.reason.split_whitespace().count() < 3 {
            return refuse("reason: say in a sentence why this is acceptable".into());
        }
        if day(&e.expires).is_none() {
            return refuse(format!(
                "expires: '{}' is not a date like 2027-01-31",
                e.expires
            ));
        }
    }
    Ok(file.exception)
}

/// A `YYYY-MM-DD` date as a day number, and nothing looser.
fn day(text: &str) -> Option<i64> {
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    text.split('-')
        .all(digits)
        .then(|| crate::rollback::epoch_days(text))
        .flatten()
}

/// Something that keeps the answer from being "one toolchain".
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub project: String,
    pub kind: Kind,
    pub tool: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub what: String,
}

impl Finding {
    fn new(project: &str, kind: Kind, tool: &str, what: impl Into<String>) -> Self {
        Finding {
            project: project.to_string(),
            kind,
            tool: tool.to_string(),
            file: None,
            what: what.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Excused {
    pub finding: Finding,
    pub reason: String,
    pub expires: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Comparison {
    pub findings: Vec<Finding>,
    pub excused: Vec<Excused>,
    /// Exceptions that have run out, or that excuse nothing any more.
    pub idle_exceptions: Vec<String>,
}

impl Comparison {
    /// Nothing is left that nobody accepted.
    pub fn passes(&self) -> bool {
        self.findings.is_empty()
    }

    /// Nothing was found at all. An accepted difference is still one.
    pub fn is_identical(&self) -> bool {
        self.passes() && self.excused.is_empty()
    }
}

/// What the comparison demands. Stated by the caller and never derived from
/// the records, or a project that stops recording a tool would pass.
pub struct Demand<'a> {
    pub projects: &'a [String],
    pub tools: &'a [String],
    /// `YYYY-MM-DD`.
    pub today: &'a str,
    pub max_age_days: i64,
}

pub fn compare(records: &[Record], demand: &Demand<'_>, exceptions: &[Exception]) -> Comparison {
    let today = day(demand.today);
    let mut findings = question(demand);
    for project in demand.projects {
        if !records.iter().any(|r| r.project == *project) {
            let what = "there is no record of what it uses";
            findings.push(Finding::new(project, Kind::Undetermined, WHOLE, what));
        }
    }
    for r in records {
        if !demand.projects.contains(&r.project) {
            let what = "it was not asked for";
            findings.push(Finding::new(&r.project, Kind::Question, WHOLE, what));
        }
        findings.extend(judge(r, demand, today));
    }
    let live: Vec<bool> = exceptions
        .iter()
        .map(|e| day(&e.expires).zip(today).is_some_and(|(e, now)| e >= now))
        .collect();
    let excepted = |project: &str, tool: &str| {
        exceptions.iter().zip(&live).any(|(e, live)| {
            *live && e.accept == Kind::Differs && e.project == project && e.tool == tool
        })
    };
    for tool in demand.tools {
        findings.extend(differences(records, demand, tool, |p| excepted(p, tool)));
    }
    let mut out = Comparison::default();
    let mut used = vec![false; exceptions.len()];
    for f in findings {
        let excuse = (0..exceptions.len()).find(|&i| live[i] && exceptions[i].covers(&f));
        match excuse {
            Some(i) => {
                used[i] = true;
                out.excused.push(Excused {
                    finding: f,
                    reason: exceptions[i].reason.clone(),
                    expires: exceptions[i].expires.clone(),
                });
            }
            None => out.findings.push(f),
        }
    }
    for (i, e) in exceptions.iter().enumerate().filter(|(i, _)| !used[*i]) {
        let why = if live[i] {
            "excuses nothing any more"
        } else {
            "has expired"
        };
        out.idle_exceptions
            .push(format!("{} (expires {}) {why}", e.describe(), e.expires));
    }
    out
}

/// A question that cannot be answered with yes must not be.
fn question(demand: &Demand<'_>) -> Vec<Finding> {
    let distinct = |names: &[String]| names.iter().collect::<BTreeSet<_>>().len();
    let mut out = Vec::new();
    let mut find = |what: &str| out.push(Finding::new(WHOLE, Kind::Question, WHOLE, what));
    if distinct(demand.projects) < demand.projects.len() {
        find("a project is named twice");
    }
    if distinct(demand.projects) < 2 || demand.tools.is_empty() {
        find("a comparison needs two projects and a tool");
    }
    out
}

/// Everything one record says against its project, before any comparison.
fn judge(r: &Record, demand: &Demand<'_>, today: Option<i64>) -> Vec<Finding> {
    let mut out = Vec::new();
    let unknown = |what: String| Finding::new(&r.project, Kind::Undetermined, WHOLE, what);
    match day(&r.recorded_on).zip(today).map(|(then, now)| now - then) {
        Some(age) if (0..=demand.max_age_days).contains(&age) => {}
        Some(age) if age > 0 => out.push(unknown(format!(
            "its record is {age} days old, more than {}",
            demand.max_age_days
        ))),
        _ => out.push(unknown(format!(
            "its record's date '{}' is not one before today",
            r.recorded_on
        ))),
    }
    for tool in demand.tools {
        if let Err((kind, why)) = usable(r, tool) {
            out.push(Finding::new(&r.project, kind, tool, why));
        }
    }
    match &r.outside_installs {
        None => out.push(unknown(format!(
            "its build files could not be searched: {}",
            r.search_error.as_deref().unwrap_or("no reason given")
        ))),
        Some(lines) => {
            for l in lines {
                if l.tool == WHOLE || demand.tools.contains(&l.tool) {
                    let what = format!("{}:{} gets it from elsewhere: {}", l.file, l.line, l.text);
                    let mut f = Finding::new(&r.project, Kind::Elsewhere, &l.tool, what);
                    f.file = Some(l.file.clone());
                    out.push(f);
                }
            }
        }
    }
    out
}

/// The projects whose `tool` is not the one most of them use.
fn differences(
    records: &[Record],
    demand: &Demand<'_>,
    tool: &str,
    excepted: impl Fn(&str) -> bool,
) -> Vec<Finding> {
    let used: Vec<Used<'_>> = records
        .iter()
        .filter(|r| demand.projects.contains(&r.project))
        .filter_map(|r| usable(r, tool).ok())
        .collect();
    // An accepted odd one out must not decide what the others are held to, so
    // a binary is ranked by who uses it without an exception; everybody
    // together breaks the tie, also when all are excepted.
    let most_used = |among: &[&Used<'_>]| {
        let mut most: Option<((bool, usize, usize), usize)> = None;
        for (i, u) in among.iter().enumerate() {
            let same = || among.iter().filter(|o| u.same_as(o));
            let rank = (
                !excepted(u.project),
                same().filter(|o| !excepted(o.project)).count(),
                same().count(),
            );
            if most.is_none_or(|(best, _)| rank > best) {
                most = Some((rank, i));
            }
        }
        most.map(|(_, i)| i)
    };
    let all: Vec<&Used<'_>> = used.iter().collect();
    let Some(common) = most_used(&all).map(|i| all[i]) else {
        return Vec::new();
    };
    used.iter()
        .filter_map(|u| {
            if !u.same_as(common) {
                return Some((u, common));
            }
            // Two binaries on one platform can both be "the same" as one on
            // another. They are still two, so each platform is compared alone.
            let near: Vec<&Used<'_>> = used
                .iter()
                .filter(|o| o.platform == u.platform && o.same_as(common))
                .collect();
            let held_to = near[most_used(&near)?];
            (!u.same_as(held_to)).then_some((u, held_to))
        })
        .map(|(u, common)| {
            let what = format!(
                "it uses {}, and {} uses {}",
                u.describe(),
                common.project,
                common.describe()
            );
            Finding::new(u.project, Kind::Differs, tool, what)
        })
        .collect()
}

/// A tool whose bytes are known and signed by a layer.
struct Used<'a> {
    project: &'a str,
    platform: &'a str,
    sha256: &'a str,
    version: &'a str,
    from: &'a Source,
}

impl Used<'_> {
    /// Equal bytes on one platform. Across platforms the bytes differ by
    /// nature, and what makes two builds "the same" is that one signed layer
    /// holds both.
    fn same_as(&self, other: &Used<'_>) -> bool {
        if self.platform == other.platform {
            self.sha256 == other.sha256
        } else {
            self.from.digest == other.from.digest && self.version == other.version
        }
    }

    fn describe(&self) -> String {
        format!(
            "{} ({}, layer {}, {})",
            self.version, self.platform, self.from.layer, self.sha256
        )
    }
}

fn usable<'a>(r: &'a Record, tool: &str) -> Result<Used<'a>, (Kind, String)> {
    let unknown = |why: &str| Err((Kind::Undetermined, why.to_string()));
    let mut named = r.tools.iter().filter(|t| t.tool == tool);
    let Some(t) = named.next() else {
        return unknown("its record does not mention it");
    };
    if named.next().is_some() {
        return unknown("its record mentions it twice");
    }
    if let Some(why) = &t.undetermined {
        return unknown(&format!(
            "which binary it uses could not be determined: {why}"
        ));
    }
    let (Some(sha256), Some(path)) = (&t.sha256, &t.path) else {
        return unknown("which binary it uses could not be determined");
    };
    let Some(from) = &t.from else {
        return Err((
            Kind::NotFromLayer,
            format!("it runs {path} ({sha256}), which is not the pinned layer's"),
        ));
    };
    let Some(version) = &t.version else {
        return unknown("the layer states no version for it");
    };
    Ok(Used {
        project: &r.project,
        platform: &r.platform,
        sha256,
        version,
        from,
    })
}

/// Is this a file that can fetch a tool during a build? Prose is not: it
/// quotes install commands nobody runs.
pub fn is_build_file(path: &str, text: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if [".md", ".rst", ".txt", ".lock"]
        .iter()
        .any(|e| name.ends_with(e))
    {
        return false;
    }
    lower.starts_with(".github/")
        || [
            "makefile",
            "gnumakefile",
            "justfile",
            "build",
            "workspace",
            "package.json",
        ]
        .contains(&name)
        || name.starts_with("dockerfile")
        || name.starts_with("containerfile")
        || [
            ".sh",
            ".bash",
            ".zsh",
            ".mk",
            ".just",
            ".bzl",
            ".bazel",
            ".nix",
            ".toml",
            ".pins",
            ".py",
            ".cmake",
            ".yml",
            ".yaml",
            ".dockerfile",
            ".ps1",
        ]
        .iter()
        .any(|e| name.ends_with(e))
        || (!name.contains('.') && text.starts_with("#!"))
}

/// Lines of one build file that get one of `tools` from outside the layer.
///
/// This reads text and does not parse a shell, so it errs towards reporting: a
/// line that is fine is accepted with a written reason, one that is not
/// reported is never seen. A line naming the layer's own hash is reported too,
/// because nothing here can tell whether the build enforces it.
pub fn outside_installs(file: &str, text: &str, tools: &[String]) -> Vec<OutsideInstall> {
    let bazel = file.ends_with(".bazel") || file.rsplit('/').next() == Some("WORKSPACE");
    let mut out = Vec::new();
    for (number, line, joined) in commands(text) {
        let lower = line.to_ascii_lowercase();
        if !joined && only_prints(&lower) {
            continue;
        }
        let mut hit = |tool: &str| {
            out.push(OutsideInstall {
                tool: tool.to_string(),
                file: file.to_string(),
                line: number,
                text: line.chars().take(160).collect(),
            });
        };
        if bazel && TOOL_CARRIERS.iter().any(|c| brings(&lower, c)) {
            hit(WHOLE);
        }
        for tool in tools {
            let name = tool.to_ascii_lowercase();
            if names(&lower, &name) && installs(&lower, &name) {
                hit(tool);
            }
        }
    }
    out
}

/// The lines of a file as commands: continued lines joined under the number of
/// the first (and marked as joined), whole-line comments left out. A trailing
/// comment stays, because telling one from quoted text takes a shell.
fn commands(text: &str) -> Vec<(usize, String, bool)> {
    let mut out: Vec<(usize, String, bool)> = Vec::new();
    let mut open = false;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let comment = ["#", "//", ";"].iter().any(|c| line.starts_with(c));
        let continues = line.ends_with('\\');
        let line = line.trim_end_matches('\\').trim_end();
        match out.last_mut() {
            Some((_, last, joined)) if open => {
                last.push(' ');
                last.push_str(line);
                *joined = true;
            }
            _ if comment || line.is_empty() => continue,
            _ => out.push((i + 1, line.to_string(), false)),
        }
        open = continues;
    }
    out
}

/// A line that prints and starts nothing else.
fn only_prints(line: &str) -> bool {
    let command = line
        .trim_start_matches("- ")
        .trim_start_matches("run:")
        .trim_start_matches([' ', '@']);
    ["echo ", "printf "].iter().any(|p| command.starts_with(p))
        && !["&", ";", "|", "$(", "`", "<(", ">", "curl", "wget"]
            .iter()
            .any(|s| command.contains(s))
}

/// Does a Bazel line bring in the module `carrier`?
fn brings(line: &str, carrier: &str) -> bool {
    let packed = line
        .split_whitespace()
        .collect::<String>()
        .replace('\'', "\"");
    // The override of a dependency names it once more; that is not a second
    // one.
    let rest = packed.replace(&format!("module_name=\"{carrier}\""), "");
    rest.contains(&format!("name=\"{carrier}\""))
        || rest.contains(&format!("/{carrier}/archive/"))
        || rest.contains(&format!("/{carrier}/releases/download/"))
}

/// `tool` as a word of its own; `LOOM_VERSION` and `loom-cli` name loom,
/// `bloom` does not.
fn names(line: &str, tool: &str) -> bool {
    line.match_indices(tool).any(|(at, _)| {
        let before = line[..at].chars().next_back();
        let after = line[at + tool.len()..].chars().next();
        !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric)
    })
}

/// Does the line have the shape of fetching something, of naming the version
/// to fetch, or of running a copy that lies around?
fn installs(line: &str, tool: &str) -> bool {
    const PHRASES: &[&str] = &[
        "releases/download",
        "releases/latest",
        "/archive/",
        "release:",
        "git clone",
        "brew install",
        "apt install",
        "apt-get install",
        "npm install",
        "pip install",
        "docker run",
        "docker pull",
        "nix run",
        "run --with ",
        "run --with=",
        "run --varve",
    ];
    // `$(cargo install x)` and `"cargo install x"` name the same command.
    let words: Vec<&str> = line
        .split(|c: char| c.is_whitespace() || "\"'`$();&|".contains(c))
        .collect();
    let says = |all: &[&str]| all.iter().all(|w| words.contains(w));
    let version_variable = line
        .split_once(&format!("{tool}_version"))
        .map(|(_, rest)| rest.trim_start())
        .and_then(|rest| rest.strip_prefix([':', '=']))
        .map(|value| value.trim_start_matches([' ', '"', '\'']))
        // Asking the tool for its version fetches nothing.
        .is_some_and(|v| !v.is_empty() && !v.starts_with("$(") && !v.starts_with('`'));
    let archive_or_copy = [format!("{tool}-v"), format!("{tool}-")].iter().any(|p| {
        line.split(p.as_str()).skip(1).any(|rest| {
            rest.starts_with(|c: char| c.is_ascii_digit())
                && [".tar", ".zip", "/"].iter().any(|s| rest.contains(s))
        })
    });
    let local_build = ["release", "debug"].iter().any(|profile| {
        line.split(&format!("target/{profile}/{tool}"))
            .skip(1)
            .any(|rest| !rest.starts_with(|c: char| c.is_alphanumeric() || c == '-' || c == '_'))
    });
    version_variable
        || archive_or_copy
        || local_build
        || says(&["cargo", "install"])
        || says(&["cargo", "binstall"])
        || says(&["gh", "release", "download"])
        || PHRASES.iter().any(|p| line.contains(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> Source {
        Source {
            realm: "acme".into(),
            layer: "2026.12.1".into(),
            digest: "sha256:layer".into(),
        }
    }

    fn record(project: &str) -> Record {
        Record {
            format: FORMAT,
            project: project.into(),
            commit: None,
            recorded_on: "2026-12-20".into(),
            platform: "linux".into(),
            layer: "2026.12.1".into(),
            layer_digest: "sha256:layer".into(),
            tools: vec![UsedTool {
                tool: "loom".into(),
                path: Some("/l/loom".into()),
                sha256: Some("sha256:aa".into()),
                version: Some("1.7.0".into()),
                from: Some(source()),
                undetermined: None,
            }],
            outside_installs: Some(vec![]),
            search_error: None,
            not_checked: NOT_CHECKED.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn check(records: &[Record], exceptions: &[Exception]) -> Comparison {
        let projects = ["a", "b", "c"].map(String::from);
        let demand = Demand {
            projects: &projects,
            tools: &["loom".to_string()],
            today: "2026-12-22",
            max_age_days: 14,
        };
        compare(records, &demand, exceptions)
    }

    fn three() -> Vec<Record> {
        ["a", "b", "c"].map(record).to_vec()
    }

    fn who(c: &Comparison) -> Vec<(&str, &str)> {
        c.findings
            .iter()
            .map(|f| (f.project.as_str(), f.tool.as_str()))
            .collect()
    }

    fn except(project: &str, tool: &str, expires: &str) -> Exception {
        Exception {
            project: project.into(),
            accept: Kind::Differs,
            tool: tool.into(),
            file: None,
            reason: "agreed until January".into(),
            expires: expires.into(),
        }
    }

    // rivet: verifies REQ-PINCHECK-001
    #[test]
    fn a_third_platform_does_not_hide_two_binaries_on_one() {
        let mut r = three();
        r[1].tools[0].sha256 = Some("sha256:bb".into());
        r[2].tools[0].sha256 = Some("sha256:cc".into());
        r[2].platform = "mac".into();
        // Whichever comes first, one of the two on linux is named, and never
        // the one that has a platform to itself.
        for order in [[0, 1, 2], [2, 0, 1], [1, 2, 0], [2, 1, 0]] {
            let r = order.map(|i| r[i].clone());
            let c = check(&r, &[]);
            assert_eq!(c.findings.len(), 1, "{order:?}: {c:?}");
            let f = &c.findings[0];
            assert!(
                f.project != "c" && f.kind == Kind::Differs,
                "{order:?}: {f:?}"
            );
            assert!(
                f.what.contains("sha256:aa") && f.what.contains("sha256:bb"),
                "{order:?}: {f:?}"
            );
        }
        // An exception for one of them accepts it, whatever the order.
        for order in [[0, 1, 2], [2, 0, 1], [1, 2, 0], [2, 1, 0]] {
            let r = order.map(|i| r[i].clone());
            for p in ["a", "b"] {
                let c = check(&r, &[except(p, "loom", "2027-01-31")]);
                assert!(c.passes() && c.excused.len() == 1, "{order:?} {p}: {c:?}");
            }
        }
    }

    // rivet: verifies REQ-PINCHECK-001
    #[test]
    fn equal_bytes_agree_and_one_other_binary_is_named() {
        let mut r = three();
        assert_eq!(check(&r, &[]), Comparison::default());
        assert!(check(&r, &[]).passes() && check(&r, &[]).is_identical());
        // The odd one out comes first, and is still the one named.
        r[0].tools[0].sha256 = Some("sha256:bb".into());
        let c = check(&r, &[]);
        assert_eq!(who(&c), [("a", "loom")]);
        assert!(!c.passes() && !c.is_identical());
        // Same version, other bytes: the version proves nothing.
        assert!(c.findings[0].what.contains("sha256:bb"));
    }

    // rivet: verifies REQ-PINCHECK-001
    #[test]
    fn across_platforms_one_signed_layer_is_what_agrees() {
        let mut r = three();
        r[2].platform = "mac".into();
        r[2].tools[0].sha256 = Some("sha256:mac".into());
        assert!(check(&r, &[]).passes());
        let mut other = r.clone();
        other[2].tools[0].from.as_mut().unwrap().digest = "sha256:other".into();
        assert_eq!(who(&check(&other, &[])), [("c", "loom")]);
        let mut other = r;
        other[2].tools[0].version = Some("1.6.0".into());
        assert_eq!(who(&check(&other, &[])), [("c", "loom")]);
    }

    // rivet: verifies REQ-PINCHECK-001
    #[test]
    fn everything_unknown_counts_against_the_project() {
        type Break = fn(&mut Record);
        use Kind::*;
        let cases: [(Break, &str, Kind); 11] = [
            (|r| r.tools.clear(), "loom", Undetermined),
            (|r| r.tools.push(r.tools[0].clone()), "loom", Undetermined),
            (|r| r.tools[0].sha256 = None, "loom", Undetermined),
            (|r| r.tools[0].path = None, "loom", Undetermined),
            (|r| r.tools[0].from = None, "loom", NotFromLayer),
            (|r| r.tools[0].version = None, "loom", Undetermined),
            (
                |r| r.tools[0].undetermined = Some("gone".into()),
                "loom",
                Undetermined,
            ),
            (|r| r.outside_installs = None, WHOLE, Undetermined),
            (|r| r.recorded_on = "2026-12-07".into(), WHOLE, Undetermined),
            (|r| r.recorded_on = "2026-12-23".into(), WHOLE, Undetermined),
            (|r| r.recorded_on = "yesterday".into(), WHOLE, Undetermined),
        ];
        for (n, (broken, tool, kind)) in cases.into_iter().enumerate() {
            let mut r = three();
            broken(&mut r[1]);
            let c = check(&r, &[]);
            assert_eq!(who(&c), [("b", tool)], "case {n}");
            assert_eq!(c.findings[0].kind, kind, "case {n}");
        }
        // Exactly the limit is still fresh.
        let mut r = three();
        r[1].recorded_on = "2026-12-08".into();
        assert!(check(&r, &[]).passes());
        // Missing and unasked-for projects.
        assert_eq!(who(&check(&three()[..2], &[])), [("c", WHOLE)]);
        let mut r = three();
        r.push(record("d"));
        assert_eq!(who(&check(&r, &[])), [("d", WHOLE)]);
    }

    // rivet: verifies REQ-PINCHECK-001
    #[test]
    fn a_comparison_of_nothing_is_not_agreement() {
        for (projects, tools) in [
            (vec![], vec!["loom"]),
            (vec!["a"], vec!["loom"]),
            (vec!["a", "b"], vec![]),
            (vec!["a", "a"], vec!["loom"]),
            (vec!["a", "b", "b"], vec!["loom"]),
        ] {
            let own = |v: Vec<&str>| v.into_iter().map(String::from).collect::<Vec<_>>();
            let demand = Demand {
                projects: &own(projects),
                tools: &own(tools),
                today: "2026-12-22",
                max_age_days: 14,
            };
            let c = compare(&[record("a"), record("b")], &demand, &[]);
            assert!(!c.passes());
        }
    }

    // rivet: verifies REQ-PINCHECK-001
    #[test]
    fn outside_installs_are_judged() {
        let mut r = three();
        let install = |tool: &str| OutsideInstall {
            tool: tool.into(),
            file: "f".into(),
            line: 1,
            text: "x".into(),
        };
        // One of a tool nobody asked about is not this comparison's business.
        r[0].outside_installs = Some(vec![install("loom"), install(WHOLE), install("witness")]);
        assert_eq!(who(&check(&r, &[])), [("a", "loom"), ("a", WHOLE)]);
    }

    // rivet: verifies REQ-PINCHECK-001
    #[test]
    fn an_exception_covers_one_thing_until_its_last_day() {
        let mut r = three();
        r[0].tools[0].sha256 = Some("sha256:bb".into());
        let c = check(&r, &[except("a", "loom", "2026-12-22")]);
        assert!(c.passes(), "{c:?}");
        assert_eq!(c.excused.len(), 1);
        assert!(c.idle_exceptions.is_empty());
        let other_kind = Exception {
            accept: Kind::NotFromLayer,
            ..except("a", "loom", "2026-12-31")
        };
        for (e, why) in [
            (except("a", "loom", "2026-12-21"), "expired"),
            (except("b", "loom", "2026-12-31"), "nothing"),
            (except("a", WHOLE, "2026-12-31"), "nothing"),
            (other_kind, "nothing"),
        ] {
            let c = check(&r, std::slice::from_ref(&e));
            assert_eq!(who(&c), [("a", "loom")], "{e:?}");
            assert!(c.idle_exceptions[0].contains(why), "{c:?}");
        }
    }

    // rivet: verifies REQ-PINCHECK-001
    #[test]
    fn an_exception_for_one_file_leaves_the_others() {
        let mut r = three();
        let install = |file: &str| OutsideInstall {
            tool: WHOLE.into(),
            file: file.into(),
            line: 1,
            text: "x".into(),
        };
        r[0].outside_installs = Some(vec![install("f"), install("g")]);
        let file = Exception {
            accept: Kind::Elsewhere,
            file: Some("f".into()),
            ..except("a", WHOLE, "2026-12-31")
        };
        let c = check(&r, &[file]);
        assert_eq!(c.excused.len(), 1);
        assert_eq!(c.findings.len(), 1);
        assert_eq!(c.findings[0].file.as_deref(), Some("g"));
    }

    // rivet: verifies REQ-PINCHECK-001
    #[test]
    fn a_difference_is_shown_also_when_everybody_is_excepted() {
        let mut r = three();
        r[0].tools[0].sha256 = Some("sha256:bb".into());
        let all = ["a", "b", "c"].map(|p| except(p, "loom", "2026-12-31"));
        let c = check(&r, &all);
        assert!(c.passes());
        assert_eq!(c.excused.len(), 1, "{c:?}");
        assert_eq!(c.excused[0].finding.project, "a");
        // Accepted, and not the same for that.
        assert!(!c.is_identical());
    }

    // rivet: verifies REQ-PINCHECK-001
    #[test]
    fn an_excepted_binary_does_not_decide_what_the_others_are_held_to() {
        // a and b share an excepted binary; c and d are what counts.
        let projects = ["a", "b", "c", "d"].map(String::from);
        let mut r = projects.each_ref().map(|p| record(p)).to_vec();
        for i in [0, 1] {
            r[i].tools[0].sha256 = Some("sha256:bb".into());
        }
        let demand = Demand {
            projects: &projects,
            tools: &["loom".to_string()],
            today: "2026-12-22",
            max_age_days: 14,
        };
        let e = [
            except("a", "loom", "2026-12-31"),
            except("b", "loom", "2026-12-31"),
        ];
        let c = compare(&r, &demand, &e);
        assert!(c.passes(), "{c:?}");
        assert_eq!(c.excused.len(), 2);
    }

    // rivet: verifies REQ-PINCHECK-001
    #[test]
    fn a_record_of_another_format_or_shape_is_refused() {
        let good = serde_json::to_value(record("a")).unwrap();
        assert_eq!(
            Record::parse(good.to_string().as_bytes()).unwrap(),
            record("a")
        );
        let mut newer = good.clone();
        newer["format"] = 2.into();
        newer["news"] = 1.into();
        assert!(matches!(
            Record::parse(newer.to_string().as_bytes()),
            Err(ToolchainError::Format(2))
        ));
        let mut unknown = good.clone();
        unknown["extra"] = 1.into();
        for bad in ["{}".to_string(), "x".to_string(), unknown.to_string()] {
            assert!(matches!(
                Record::parse(bad.as_bytes()),
                Err(ToolchainError::Record(_))
            ));
        }
    }

    // rivet: verifies REQ-PINCHECK-001
    #[test]
    fn exceptions_need_a_kind_a_reason_and_a_date() {
        let file = |accept: &str, reason: &str, expires: &str| {
            format!(
                "[[exception]]\nproject='a'\ntool='loom'\n{accept}\nreason='{reason}'\nexpires='{expires}'\n"
            )
        };
        let good = "moves with the next run";
        let differs = "accept='differs'";
        for accept in [
            differs,
            "accept='not-from-layer'",
            "accept='elsewhere'\nfile='f'",
        ] {
            let read = parse_exceptions(&file(accept, good, "2027-01-31"));
            assert_eq!(read.unwrap().len(), 1, "{accept}");
        }
        assert_eq!(parse_exceptions("").unwrap(), []);
        for accept in [
            "",
            "accept='undetermined'",
            "accept='yanked'",
            "accept='question'",
            "accept='elsewhere'",
            "accept='known-problem'",
            "accept='differs'\nfile='f'",
            "accept='differs'\nproblem='P'",
        ] {
            let read = parse_exceptions(&file(accept, good, "2027-01-31"));
            assert!(read.is_err(), "{accept}");
        }
        for (reason, expires) in [
            ("", "2027-01-31"),
            ("TBD", "2027-01-31"),
            ("none", "2027-01-31"),
            ("TODO later", "2027-01-31"),
            (good, "never"),
            (good, "2027-02-30"),
            (good, "2027-+1-31"),
            (good, "2027-01-31T00:00:00Z"),
            (good, "\u{e9}027-01-3"),
        ] {
            let read = parse_exceptions(&file(differs, reason, expires));
            assert!(read.is_err(), "{reason} {expires}");
        }
        assert!(
            parse_exceptions("[[exceptions]]").is_err(),
            "a typo is not an empty file"
        );
    }

    // rivet: verifies REQ-PINCHECK-001
    #[test]
    fn the_spellings_real_projects_use_are_found() {
        let tools = ["loom", "meld", "synth"].map(String::from);
        let found = |file: &str, line: &str| -> Vec<String> {
            outside_installs(file, line, &tools)
                .into_iter()
                .map(|o| o.tool)
                .collect()
        };
        for (line, tool) in [
            (
                "cargo install loom-cli --git https://github.com/o/loom --tag v1.5.1",
                "loom",
            ),
            ("  LOOM_VERSION: \"1.5.1\"", "loom"),
            ("MELD_VERSION=v0.77.0", "meld"),
            (
                "gh release download \"$MELD_VERSION\" --repo o/meld",
                "meld",
            ),
            (
                "curl -L https://github.com/o/synth/releases/download/v0.90.0/x",
                "synth",
            ),
            (
                "loom/loom 9583 release:o/loom@v1.4.0!loom-v1.4.0-aarch64.tar.gz!loom",
                "loom",
            ),
            ("  loom-1.4.0-linux.tar.gz)", "loom"),
            ("cargo +stable install \\\n  loom-cli", "loom"),
            ("git clone https://github.com/o/loom", "loom"),
            ("curl -L https://github.com/o/loom/archive/v1.4.zip", "loom"),
            (
                "curl -L https://x/o/loom/releases/latest/download/l",
                "loom",
            ),
            ("gh -R o/loom release download v1", "loom"),
            ("MELD=${MELD:-../meld/target/release/meld}", "meld"),
            ("SYNTH=${SYNTH:-$HOME/t/synth-0.57.0/synth}", "synth"),
            ("varve run --with loom@1.4.0 -- make", "loom"),
            ("- run: echo hi && cargo install loom-cli", "loom"),
            ("echo \"$(cargo install loom-cli)\"", "loom"),
            ("echo `cargo install loom-cli`", "loom"),
            ("echo x & cargo install loom-cli", "loom"),
            ("echo 'cargo install loom-cli' > setup.sh", "loom"),
            ("printf \" #\"; cargo install loom-cli", "loom"),
            ("say 'a #1' it's; cargo install loom-cli", "loom"),
            ("echo \\\" # \"; cargo install loom-cli", "loom"),
            ("echo hi # \\\ncargo install loom-cli", "loom"),
            // Read too much rather than too little: accepted with a reason.
            ("cargo install rivet # loom comes from varve", "loom"),
        ] {
            assert_eq!(found("x.sh", line), [tool], "{line}");
        }
        for line in [
            "# cargo install loom",
            "// LOOM_VERSION=1",
            "varve run loom a.wasm",
            "cargo install bloom looming",
            "cargo install rivet",
            "echo \"$LOOM_VERSION\"",
            "loom-cli --help",
            "loom-2nd-pass.sh",
            "LOOM_VERSION=$(loom --version)",
            "echo \"loom_version=$(varve run loom --version)\" >> $GITHUB_OUTPUT",
            "- run: echo 'not cargo install loom-cli'",
            "cp target/release/loom-helper x",
        ] {
            assert_eq!(found("x.sh", line), [""; 0], "{line}");
        }
        let dep = "bazel_dep(name = \"rules_wasm_component\", version = \"1\")";
        assert_eq!(found("MODULE.bazel", dep), [WHOLE]);
        assert_eq!(
            found("MODULE.bazel", "    name=\"rules_wasm_component\","),
            [WHOLE]
        );
        for line in [
            "    name = 'rules_wasm_component',",
            "git_override(module_name = \"rules_wasm_component\"); bazel_dep(name = \"rules_wasm_component\")",
            "urls = [\"https://github.com/o/rules_wasm_component/archive/v1.tar.gz\"],",
            "url = \"https://github.com/o/rules_wasm_component/releases/download/v1/r.tar.gz\",",
        ] {
            assert_eq!(found("MODULE.bazel", line), [WHOLE], "{line}");
            assert_eq!(found("third_party/WORKSPACE", line), [WHOLE], "{line}");
        }
        // One dependency is one finding: not its override, its loads or prose.
        for line in [
            "    module_name = \"rules_wasm_component\",",
            "load(\"@rules_wasm_component//wasm:defs.bzl\", \"meld_fuse\")",
            "tracked via rules_wasm_component.",
        ] {
            assert_eq!(found("MODULE.bazel", line), [""; 0], "{line}");
        }
        assert_eq!(found("x.sh", dep), [""; 0]);
        let at = outside_installs("f.sh", "\n\n  cargo install loom", &tools);
        assert_eq!((at[0].line, at[0].text.as_str()), (3, "cargo install loom"));
    }

    // rivet: verifies REQ-PINCHECK-001
    #[test]
    fn build_files_are_told_from_prose() {
        for yes in [
            ".github/workflows/a.yml",
            "tools/a.sh",
            "Makefile",
            "x/BUILD",
            "MODULE.bazel",
            "deps/artifacts.pins",
            "Dockerfile.ci",
            "a/justfile",
            "x.bzl",
        ] {
            assert!(is_build_file(yes, ""), "{yes}");
        }
        for no in [
            "README.md",
            ".github/release-notes/v1.md",
            "src/lib.rs",
            "Cargo.lock",
            "MODULE.bazel.lock",
            "n.txt",
        ] {
            assert!(!is_build_file(no, ""), "{no}");
        }
        assert!(is_build_file("tools/fetch", "#!/bin/sh\n"));
        assert!(!is_build_file("LICENSE", "text"));
        for yes in [
            "action.yml",
            ".gitlab-ci.yml",
            "Containerfile",
            "package.json",
        ] {
            assert!(is_build_file(yes, ""), "{yes}");
        }
    }
}
