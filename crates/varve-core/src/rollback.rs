//! Anti-rollback and staleness verdicts (REQ-ROLLBACK-001, DD-005).
//!
//! The SUIT/Uptane discipline: the client persists, per release line, the
//! highest release counter it has ever accepted — the high-water mark — and
//! hard-rejects any layer below it. Counters are scoped *per line*, so a
//! consumer frozen on 2026.07 keeps rollback protection inside that line
//! without ever being pressured toward 2026.08.
//!
//! Time is an input, never sampled here: staleness verdicts are pure
//! functions of (issued-at, now, threshold), so they are testable and the
//! trusted base stays free of clock-reading policy.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::layer::Line;
use crate::manifest::LayerManifest;

/// Outcome of the anti-rollback check for one manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackVerdict {
    /// Counter at or above the recorded mark (or first contact): acceptable.
    Accept,
    /// Counter strictly below the recorded high-water mark: rejected.
    Rollback {
        line: String,
        presented: u64,
        high_water: u64,
    },
    /// FIRST CONTACT, below the line's signed floor: rejected
    /// (REQ-FIRSTCONTACT-001).
    ///
    /// A client with no mark for a line used to accept any counter, because
    /// there was nothing to compare against. That is the one moment when
    /// anti-rollback — the property this tool exists for — protects nobody,
    /// and it is exactly the moment an attacker chooses: a brand-new checkout,
    /// a fresh CI runner, a new machine. Every one of those is a first
    /// contact, so "first contact is rare" is false in precisely the
    /// environments varve is built for.
    ///
    /// The realm states a floor in its signed line-status, so a consumer with
    /// no history still has one.
    BelowFloor {
        line: String,
        presented: u64,
        floor: u64,
    },
}

/// Persisted high-water marks, one per release line, stored under the varve
/// root (NOT inside the core — the core holds evidence, this is client state).
///
/// Each accepted counter is an entry of its own: an empty file
/// `state/high-water-marks/<line>-<counter>`. Nothing is ever overwritten, so
/// two installs at once cannot undo each other's marks and an install that is
/// killed leaves either the whole entry or none (REQ-MARKSAPART-001). A line's
/// mark is the highest counter found.
///
/// `state/high-water-marks.json`, the one file of the versions before that, is
/// read as well and kept up to date, because an older varve may share the root.
#[derive(Debug)]
pub struct HighWaterMarks {
    state: PathBuf,
    marks: BTreeMap<String, u64>,
    /// Documents a source VERIFIED during this run (varve#311). Memory only,
    /// never written: see [`Self::carry_index`].
    carried: Carried,
}

#[derive(Debug, Default)]
struct Carried {
    index: BTreeMap<String, crate::lineindex::LineIndex>,
    status: BTreeMap<String, crate::linestatus::LineStatus>,
}

#[derive(Debug, thiserror::Error)]
pub enum RollbackError {
    // The io source is NOT repeated in the message: anyhow's `{err:#}` chain
    // already appends every source, and including it here printed the cause
    // twice (varve#60).
    #[error("io error at {path}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "{path} is damaged: {reason}. It is the file in which versions of varve before v0.49.0 keep \
         the high-water marks, and it may hold a mark that is recorded nowhere else, so this is \
         refused. To go on without it, run `mv '{path}' '{path}.damaged'`, then install the newest \
         layer of each line you use once, one after the other"
    )]
    Corrupt { path: String, reason: String },
    #[error(
        "an older varve was writing {path} while this install brought it up to date, and what it \
         wrote is incomplete: {reason}. It is kept as {copy}. Install once more the newest layer of \
         the line the older varve was installing"
    )]
    Late {
        path: String,
        copy: String,
        reason: String,
    },
}

impl HighWaterMarks {
    /// Load the marks stored under `root` (missing file = first contact).
    pub fn load(root: &Path) -> Result<Self, RollbackError> {
        let mut marks = HighWaterMarks {
            state: root.join("state"),
            marks: BTreeMap::new(),
            carried: Carried::default(),
        };
        marks.refresh()?;
        Ok(marks)
    }

    /// Take in what other installs have recorded since; no mark falls.
    pub fn refresh(&mut self) -> Result<(), RollbackError> {
        for (line, counter) in read_file(&self.state.join(FILE))? {
            raise(&mut self.marks, line, counter);
        }
        for (line, counter) in read_entries(&self.state.join(ENTRIES))? {
            raise(&mut self.marks, line, counter);
        }
        Ok(())
    }

    /// Remember a line index that VERIFIED against the realm's root during this
    /// run, so a later source in the same operation is judged against it even
    /// when the source that proved it failed over before its attempt finished
    /// (varve#311: a later source must never pass against a lower bar than an
    /// earlier one proved).
    ///
    /// In memory only. Nothing is persisted here: persisting is the install's
    /// own step 7, and a run that ends in a refusal must not leave a raised
    /// state behind (the cache that decides `has_local_history` is untouched).
    /// The caller passes only a document that passed signature verification;
    /// the highest counter is kept.
    pub fn carry_index(&mut self, doc: crate::lineindex::LineIndex) {
        let keep = self
            .carried
            .index
            .get(&doc.line)
            .is_none_or(|have| doc.counter > have.counter);
        if keep {
            self.carried.index.insert(doc.line.clone(), doc);
        }
    }

    /// The highest verified index carried for `line` this run, if any.
    pub fn carried_index(&self, line: &str) -> Option<crate::lineindex::LineIndex> {
        self.carried.index.get(line).cloned()
    }

    /// As [`Self::carry_index`], for a verified line-status.
    pub fn carry_status(&mut self, doc: crate::linestatus::LineStatus) {
        let keep = self
            .carried
            .status
            .get(&doc.line)
            .is_none_or(|have| doc.counter > have.counter);
        if keep {
            self.carried.status.insert(doc.line.clone(), doc);
        }
    }

    /// The highest verified line-status carried for `line` this run, if any.
    pub fn carried_status(&self, line: &str) -> Option<crate::linestatus::LineStatus> {
        self.carried.status.get(line).cloned()
    }

    /// The recorded mark for a line, if any.
    pub fn mark(&self, line: &Line) -> Option<u64> {
        self.marks.get(&line.to_string()).copied()
    }

    /// Check a manifest against the marks. `Accept` does NOT advance the
    /// mark — call [`Self::advance`] after the layer is fully verified and
    /// laid down, so a failed install cannot burn the mark.
    pub fn check(&self, manifest: &LayerManifest) -> RollbackVerdict {
        self.check_with_floor(manifest, None)
    }

    /// The check, with the realm's signed per-line floor when one is known
    /// (REQ-FIRSTCONTACT-001).
    ///
    /// `floor` must come from a line-status document that has ALREADY been
    /// verified against the realm's trust root. An unverified floor would be
    /// an attacker-chosen number, and a floor of zero from a forged document
    /// is worse than no floor at all — it looks like protection.
    ///
    /// The local mark still wins where it is higher: a consumer who has
    /// accepted counter 9 must not be walked back to a realm-stated floor of
    /// 3. The floor raises the bottom for someone who has no history; it never
    /// lowers it for someone who does.
    pub fn check_with_floor(
        &self,
        manifest: &LayerManifest,
        floor: Option<u64>,
    ) -> RollbackVerdict {
        let line = manifest.layer.line().to_string();
        match self.marks.get(&line) {
            Some(&high_water) if manifest.counter < high_water => RollbackVerdict::Rollback {
                line,
                presented: manifest.counter,
                high_water,
            },
            // A recorded mark at or above the presented counter is the
            // consumer's own history and is authoritative; the floor has
            // nothing to add.
            Some(_) => RollbackVerdict::Accept,
            None => match floor {
                Some(floor) if manifest.counter < floor => RollbackVerdict::BelowFloor {
                    line,
                    presented: manifest.counter,
                    floor,
                },
                _ => RollbackVerdict::Accept,
            },
        }
    }

    /// Record acceptance of a manifest: raise the line's mark to the
    /// manifest's counter (never lowers) and persist.
    pub fn advance(&mut self, manifest: &LayerManifest) -> Result<(), RollbackError> {
        self.record(manifest, &mut |_| ())
    }

    /// The mark's own entry comes first, it is what counts; then the file older
    /// versions read is brought up to date, but not before every mark it holds
    /// is an entry on disk. `reached` is for tests, which stop there or write
    /// what an older varve would.
    ///
    /// If something after the entry fails, on a full disk for example, the
    /// install ends with an error and the mark stands all the same. That is
    /// intended: it is recorded only after the layer was verified and laid down.
    fn record(
        &mut self,
        manifest: &LayerManifest,
        reached: &mut dyn FnMut(Step),
    ) -> Result<(), RollbackError> {
        let line = manifest.layer.line().to_string();
        raise(&mut self.marks, line.clone(), manifest.counter);
        self.write_entries([(line.as_str(), self.marks[&line])], reached)?;

        let path = self.state.join(FILE);
        let old = read_file(&path)?;
        self.keep(&old, reached)?;
        self.refresh()?;
        if old == self.marks {
            return Ok(());
        }
        // An older varve writes in place. A second name for its file shows what
        // it wrote up to the moment ours takes the name. A file system without
        // second names leaves that moment open.
        let aside = self.state.join(format!(".{FILE}.{:016x}", random()));
        let linked = std::fs::hard_link(&path, &aside).is_ok();
        reached(Step::Replacing);
        let bytes = serde_json::to_vec_pretty(&self.marks).expect("marks serialize");
        let replaced = replace_file(&self.state, &path, &bytes);
        let late = if linked {
            let late = read_file(&aside).map_err(|e| match e {
                RollbackError::Corrupt { reason, .. } => RollbackError::Late {
                    path: path.display().to_string(),
                    copy: aside.display().to_string(),
                    reason,
                },
                other => other,
            });
            if late.is_ok() {
                let _ = std::fs::remove_file(&aside);
            }
            late
        } else {
            Ok(BTreeMap::new())
        };
        replaced?;
        self.keep(&late?, reached)
    }

    /// Give every mark that only the older file holds an entry of its own.
    fn keep(
        &mut self,
        old: &BTreeMap<String, u64>,
        reached: &mut dyn FnMut(Step),
    ) -> Result<(), RollbackError> {
        let mut entries = BTreeMap::new();
        for (line, counter) in read_entries(&self.state.join(ENTRIES))? {
            raise(&mut entries, line, counter);
        }
        let missing: Vec<(&str, u64)> = old
            .iter()
            .filter(|&(line, mark)| entries.get(line).is_none_or(|have| have < mark))
            .filter(|(line, mark)| parse_entry(&format!("{line}-{mark}")).is_some())
            .map(|(line, &mark)| (line.as_str(), mark))
            .collect();
        for &(line, mark) in &missing {
            raise(&mut self.marks, line.to_string(), mark);
        }
        if missing.is_empty() {
            return Ok(());
        }
        self.write_entries(missing, reached)
    }

    /// An entry is an empty file, so making its name survive a power cut is
    /// all there is to make durable, once for all of them. It is done though an
    /// entry exists: the install that wrote it may have ended before.
    fn write_entries<'a>(
        &self,
        marks: impl IntoIterator<Item = (&'a str, u64)>,
        reached: &mut dyn FnMut(Step),
    ) -> Result<(), RollbackError> {
        let dir = self.state.join(ENTRIES);
        for (line, mark) in marks {
            let entry = dir.join(format!("{line}-{mark}"));
            if entry.is_file() {
                continue;
            }
            std::fs::create_dir_all(&dir).map_err(|e| io(&dir, e))?;
            std::fs::File::create(&entry).map_err(|e| io(&entry, e))?;
        }
        reached(Step::Flushing);
        sync_dir(&dir)?;
        // The folder's own name, for the first entry ever.
        sync_dir(&self.state)
    }
}

/// The moments in [`HighWaterMarks::record`] a test can stop at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Entries are written and about to be flushed to disk.
    Flushing,
    /// Everything is flushed; the older file is about to be replaced.
    Replacing,
}

const FILE: &str = "high-water-marks.json";
const ENTRIES: &str = "high-water-marks";

fn io(path: &Path, source: std::io::Error) -> RollbackError {
    RollbackError::Io {
        path: path.display().to_string(),
        source,
    }
}

/// Raise `line` to `counter`; a mark never falls.
fn raise(marks: &mut BTreeMap<String, u64>, line: String, counter: u64) {
    let mark = marks.entry(line).or_insert(0);
    *mark = (*mark).max(counter);
}

/// An older varve empties the file and writes it again, so what looks damaged
/// may be half written: it gets half a second to finish.
fn read_file(path: &Path) -> Result<BTreeMap<String, u64>, RollbackError> {
    let mut read = read_file_once(path);
    for _ in 0..10 {
        if !matches!(read, Err(RollbackError::Corrupt { .. })) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        read = read_file_once(path);
    }
    read
}

fn read_file_once(path: &Path) -> Result<BTreeMap<String, u64>, RollbackError> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| RollbackError::Corrupt {
            path: path.display().to_string(),
            reason: e.to_string(),
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(io(path, e)),
    }
}

fn read_entries(dir: &Path) -> Result<Vec<(String, u64)>, RollbackError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io(dir, e)),
    };
    let mut found = Vec::new();
    for entry in entries {
        let name = entry.map_err(|e| io(dir, e))?.file_name();
        found.extend(name.to_str().and_then(parse_entry));
    }
    Ok(found)
}

/// `<line>-<counter>`, exactly as [`HighWaterMarks::write_entries`] writes it; any
/// other name in the folder is not ours.
fn parse_entry(name: &str) -> Option<(String, u64)> {
    let (line, counter) = name.split_once('-')?;
    let line: Line = line.parse().ok()?;
    let counter: u64 = counter.parse().ok()?;
    (format!("{line}-{counter}") == name).then(|| (line.to_string(), counter))
}

/// Random, not the process number: containers sharing a volume can have the
/// same one.
fn random() -> u64 {
    use std::hash::{BuildHasher, Hasher, RandomState};
    RandomState::new().build_hasher().finish()
}

/// Replace `path` by a rename, so that a reader sees the old file or the new
/// one and a process killed on the way leaves the old one whole.
fn replace_file(dir: &Path, path: &Path, bytes: &[u8]) -> Result<(), RollbackError> {
    use std::io::Write;
    // `create_new` refuses a name in use.
    let tmp = dir.join(format!(".{FILE}.{:016x}", random()));
    let written = std::fs::File::create_new(&tmp)
        .and_then(|mut f| f.write_all(bytes).and_then(|()| f.sync_all()))
        .and_then(|()| std::fs::rename(&tmp, path));
    if let Err(e) = written {
        // The rename did not happen; the leftover is only this run's.
        let _ = std::fs::remove_file(&tmp);
        return Err(io(path, e));
    }
    sync_dir(dir)
}

/// Make a new name in `dir` survive a power cut. Some network and container
/// file systems cannot flush a folder and say so; there the name is as durable
/// as they make it, and an install must still be possible.
fn sync_dir(dir: &Path) -> Result<(), RollbackError> {
    #[cfg(unix)]
    match std::fs::File::open(dir).and_then(|d| d.sync_all()) {
        Err(e) if !cannot_flush_a_folder(e.kind()) => return Err(io(dir, e)),
        _ => {}
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

#[cfg(unix)]
fn cannot_flush_a_folder(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind::{InvalidInput, Unsupported};
    matches!(kind, InvalidInput | Unsupported)
}

/// Staleness verdict: how old is the layer's issued-at relative to `now`?
/// Both are RFC 3339 strings; `threshold_days` is policy supplied by the
/// caller. Returns `Some(age_days)` when the layer is older than the
/// threshold — a warning, never a rejection: a frozen consumer's layer aging
/// is expected, staying silently ignorant of it is not.
pub fn staleness_warning(issued_at: &str, now: &str, threshold_days: u32) -> Option<i64> {
    let age = epoch_days(now)? - epoch_days(issued_at)?;
    (age > i64::from(threshold_days)).then_some(age)
}

/// Days since the civil epoch for the date part of an RFC 3339 timestamp.
/// Day resolution is deliberate: staleness policy is measured in days, so
/// sub-day precision would only manufacture spurious boundary cases.
// Public so the manifest parser can reject a malformed issued-at at parse
// time (F2, 2026-08-08 audit) — the producer and the staleness verdict must
// agree on what a valid date is, so there is one function.
pub fn epoch_days(rfc3339: &str) -> Option<i64> {
    // Accept "YYYY-MM-DD", optionally followed by "T…" (the time part is not
    // used at day resolution). The date must be exactly 10 chars with dashes
    // at positions 4 and 7 — each guard independently reachable.
    let date = rfc3339.split_once('T').map_or(rfc3339, |(d, _)| d);
    let b = date.as_bytes();
    if date.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let y: i64 = date[0..4].parse().ok()?;
    let m: i64 = date[5..7].parse().ok()?;
    let d: i64 = date[8..10].parse().ok()?;
    if !(1..=12).contains(&m) {
        return None;
    }
    // Real days-per-month incl. the Gregorian leap rule — Feb 31 is not a
    // date (the old 1..=31 check let impossible days through).
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if d < 1 || d > dim[(m - 1) as usize] {
        return None;
    }
    // Howard Hinnant's days_from_civil.
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

#[cfg(test)]
mod tests {
    fn idx(line: &str, counter: u64, digest: &str) -> crate::lineindex::LineIndex {
        crate::lineindex::LineIndex {
            line: line.into(),
            counter,
            issued_at: "2026-08-18T00:00:00Z".into(),
            layers: vec![crate::lineindex::IndexedLayer {
                layer: format!("{line}.0"),
                digest: digest.into(),
                channel: "rolling".into(),
                counter: 1,
            }],
        }
    }

    fn status(line: &str, counter: u64, min: Option<u64>) -> crate::linestatus::LineStatus {
        crate::linestatus::LineStatus {
            line: line.into(),
            counter,
            issued_at: "2026-08-18T00:00:00Z".into(),
            support_until: None,
            min_counter: min,
            yanked: Default::default(),
            known_problems: Vec::new(),
        }
    }

    // rivet: verifies REQ-MIRROR-002
    #[test]
    fn carried_documents_keep_the_highest_counter_per_line_and_never_touch_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let mut marks = HighWaterMarks::load(tmp.path()).unwrap();
        assert!(marks.carried_index("2026.08").is_none());
        assert!(marks.carried_status("2026.08").is_none());

        marks.carry_index(idx("2026.08", 5, "sha256:aa"));
        // Lower, and an equal one with other content, do not displace it.
        marks.carry_index(idx("2026.08", 2, "sha256:bb"));
        marks.carry_index(idx("2026.08", 5, "sha256:cc"));
        assert_eq!(
            marks.carried_index("2026.08"),
            Some(idx("2026.08", 5, "sha256:aa"))
        );
        marks.carry_index(idx("2026.08", 7, "sha256:dd"));
        assert_eq!(marks.carried_index("2026.08").unwrap().counter, 7);
        // Per line.
        assert!(marks.carried_index("2026.09").is_none());

        marks.carry_status(status("2026.08", 3, Some(5)));
        marks.carry_status(status("2026.08", 2, None));
        assert_eq!(
            marks.carried_status("2026.08"),
            Some(status("2026.08", 3, Some(5)))
        );
        // An equal counter does not displace the first (a tie keeps it).
        marks.carry_status(status("2026.08", 3, Some(9)));
        assert_eq!(
            marks.carried_status("2026.08"),
            Some(status("2026.08", 3, Some(5)))
        );
        marks.carry_status(status("2026.08", 4, Some(6)));
        assert_eq!(
            marks.carried_status("2026.08").unwrap().min_counter,
            Some(6)
        );
        assert!(marks.carried_status("2026.09").is_none());

        // In memory only: a reload sees nothing, and no file was written.
        assert!(
            HighWaterMarks::load(tmp.path())
                .unwrap()
                .carried_index("2026.08")
                .is_none()
        );
        assert!(!tmp.path().join("state").exists());
    }

    // rivet: verifies REQ-PROOF-001
    #[test]
    fn the_leap_rule_holds_at_the_year_the_solver_found() {
        // cargo-mutants left three survivors here on 2026-08-08, all
        // "replace || with && in epoch_days" — the Gregorian leap predicate.
        // proptest never sampled a year that distinguishes the mutant. ordeal
        // did: y = 8192 (divisible by 4, not by 100, not by 400), so it is a
        // leap year under the correct rule and NOT under the mutant. That
        // makes 8192-02-29 the date the mutant must get wrong.
        // See proofs/epoch-days-leap-mutant-is-distinguishable.smt2.
        assert!(
            epoch_days("8192-02-29").is_some(),
            "8192 is a leap year: 8192-02-29 must be a real date"
        );
        // The neighbouring non-leap cases the same predicate must reject.
        assert!(
            epoch_days("8100-02-29").is_none(),
            "8100 %% 100 == 0, %% 400 != 0"
        );
        assert!(epoch_days("8000-02-29").is_some(), "8000 %% 400 == 0");
        assert!(
            epoch_days("8193-02-29").is_none(),
            "8193 is not divisible by 4"
        );
    }
    use super::*;
    use crate::manifest::{LayerManifest, fixtures};

    fn manifest(layer: &str, counter: u64) -> LayerManifest {
        LayerManifest::parse(&fixtures::manifest(
            layer,
            "qualified",
            counter,
            "2026-07-31T09:14:00Z",
        ))
        .unwrap()
    }

    // rivet: verifies REQ-ROLLBACK-001
    #[test]
    fn first_contact_accepts_and_advance_records_the_mark() {
        let tmp = tempfile::tempdir().unwrap();
        let mut hwm = HighWaterMarks::load(tmp.path()).unwrap();
        let m = manifest("2026.07.0", 3);
        assert_eq!(hwm.check(&m), RollbackVerdict::Accept);
        assert_eq!(hwm.mark(m.layer.line()), None, "check must not advance");
        hwm.advance(&m).unwrap();
        assert_eq!(hwm.mark(m.layer.line()), Some(3));
    }

    /// `advance` never lowers a mark — and it says so in its doc, which
    /// nothing tested until varve#210.
    ///
    /// An infra report measuring a 12-runner fleet found marks of 4 written
    /// on 09-23 sitting beside marks of 3 written on 09-30, and reasonably
    /// read that as something rewriting the mark downward. It is not: the
    /// real cause is state LOSS and re-seeding, because a missing file loads
    /// as first contact. But the claim being untested is how that reading
    /// stayed plausible, and "repair the mark" is exactly the fix somebody
    /// reaches for next. A lowered mark silently re-accepts every layer the
    /// consumer has already moved past.
    // rivet: verifies REQ-ROLLBACK-001
    #[test]
    fn advance_never_lowers_a_mark_however_it_is_called() {
        let tmp = tempfile::tempdir().unwrap();
        let mut hwm = HighWaterMarks::load(tmp.path()).unwrap();
        hwm.advance(&manifest("2026.07.3", 9)).unwrap();
        assert_eq!(hwm.mark(manifest("2026.07.0", 1).layer.line()), Some(9));

        // Every counter below the mark, including zero, leaves it alone.
        for lower in [8, 4, 1, 0] {
            hwm.advance(&manifest("2026.07.0", lower)).unwrap();
            assert_eq!(
                hwm.mark(manifest("2026.07.0", 1).layer.line()),
                Some(9),
                "advancing with counter {lower} lowered the mark"
            );
        }
        // Equal is a no-op; higher still raises.
        hwm.advance(&manifest("2026.07.3", 9)).unwrap();
        assert_eq!(hwm.mark(manifest("2026.07.0", 1).layer.line()), Some(9));
        hwm.advance(&manifest("2026.07.4", 10)).unwrap();
        assert_eq!(hwm.mark(manifest("2026.07.0", 1).layer.line()), Some(10));

        // And it survives a reload, because the refusal an operator meets is
        // served from the file and not from this process's memory.
        let reloaded = HighWaterMarks::load(tmp.path()).unwrap();
        assert_eq!(
            reloaded.mark(manifest("2026.07.0", 1).layer.line()),
            Some(10),
            "the mark did not persist at its highest value"
        );
    }

    // rivet: verifies REQ-ROLLBACK-001
    #[test]
    fn a_counter_below_the_mark_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let mut hwm = HighWaterMarks::load(tmp.path()).unwrap();
        hwm.advance(&manifest("2026.07.1", 4)).unwrap();
        let verdict = hwm.check(&manifest("2026.07.0", 3));
        assert_eq!(
            verdict,
            RollbackVerdict::Rollback {
                line: "2026.07".into(),
                presented: 3,
                high_water: 4
            }
        );
    }

    // rivet: verifies REQ-ROLLBACK-001
    #[test]
    fn an_equal_counter_reinstalls_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let mut hwm = HighWaterMarks::load(tmp.path()).unwrap();
        hwm.advance(&manifest("2026.07.0", 3)).unwrap();
        assert_eq!(
            hwm.check(&manifest("2026.07.0", 3)),
            RollbackVerdict::Accept
        );
    }

    // rivet: verifies REQ-ROLLBACK-001
    #[test]
    fn counters_are_scoped_per_line() {
        let tmp = tempfile::tempdir().unwrap();
        let mut hwm = HighWaterMarks::load(tmp.path()).unwrap();
        hwm.advance(&manifest("2026.08.0", 9)).unwrap();
        // The August line's mark must not embargo the July line: wohl stays
        // frozen on July without being pressured forward.
        assert_eq!(
            hwm.check(&manifest("2026.07.0", 1)),
            RollbackVerdict::Accept
        );
    }

    // rivet: verifies REQ-ROLLBACK-001
    #[test]
    fn marks_survive_a_new_session() {
        let tmp = tempfile::tempdir().unwrap();
        {
            let mut hwm = HighWaterMarks::load(tmp.path()).unwrap();
            hwm.advance(&manifest("2026.07.1", 5)).unwrap();
        }
        let hwm = HighWaterMarks::load(tmp.path()).unwrap();
        assert_eq!(
            hwm.check(&manifest("2026.07.0", 2)),
            RollbackVerdict::Rollback {
                line: "2026.07".into(),
                presented: 2,
                high_water: 5
            }
        );
    }

    // rivet: verifies REQ-MARKSAPART-001
    #[test]
    fn an_install_that_started_earlier_keeps_the_marks_others_wrote_meanwhile() {
        let tmp = tempfile::tempdir().unwrap();
        // Both start before either has recorded anything.
        let mut slow = HighWaterMarks::load(tmp.path()).unwrap();
        let mut quick = HighWaterMarks::load(tmp.path()).unwrap();
        quick.advance(&manifest("2026.07.2", 9)).unwrap();
        // Another line, then an older layer of the same line.
        slow.advance(&manifest("2026.08.0", 3)).unwrap();
        slow.advance(&manifest("2026.07.1", 4)).unwrap();
        let now = HighWaterMarks::load(tmp.path()).unwrap();
        assert_eq!(now.mark(manifest("2026.07.0", 1).layer.line()), Some(9));
        assert_eq!(now.mark(manifest("2026.08.0", 1).layer.line()), Some(3));
        // The file older versions read says the same.
        let old: BTreeMap<String, u64> = serde_json::from_slice(
            &std::fs::read(tmp.path().join("state/high-water-marks.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            old,
            BTreeMap::from([("2026.07".into(), 9), ("2026.08".into(), 3)])
        );
    }

    // rivet: verifies REQ-MARKSAPART-001
    #[test]
    fn a_mark_holds_when_the_older_file_lost_it_or_is_gone() {
        let tmp = tempfile::tempdir().unwrap();
        HighWaterMarks::load(tmp.path())
            .unwrap()
            .advance(&manifest("2026.07.2", 9))
            .unwrap();
        let line = manifest("2026.07.0", 1);
        let file = tmp.path().join("state/high-water-marks.json");
        std::fs::write(&file, br#"{"2026.07": 4}"#).unwrap();
        let marks = HighWaterMarks::load(tmp.path()).unwrap();
        assert_eq!(marks.mark(line.layer.line()), Some(9));
        std::fs::remove_file(&file).unwrap();
        let marks = HighWaterMarks::load(tmp.path()).unwrap();
        assert_eq!(marks.mark(line.layer.line()), Some(9));
        // A higher number an older version wrote counts as well.
        std::fs::write(&file, br#"{"2026.07": 12, "2026.06": 2}"#).unwrap();
        let marks = HighWaterMarks::load(tmp.path()).unwrap();
        assert_eq!(marks.mark(line.layer.line()), Some(12));
        assert_eq!(marks.mark(manifest("2026.06.0", 1).layer.line()), Some(2));
    }

    // rivet: verifies REQ-MARKSAPART-001
    #[test]
    fn the_older_file_is_replaced_whole_and_never_written_in_place() {
        // A second name for the same file keeps the old content only if the
        // new one arrives by a rename: a process killed while writing can then
        // never leave half a file behind.
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        let file = state.join("high-water-marks.json");
        std::fs::write(&file, br#"{"2026.06": 2}"#).unwrap();
        let second = tmp.path().join("second");
        std::fs::hard_link(&file, &second).unwrap();
        HighWaterMarks::load(tmp.path())
            .unwrap()
            .advance(&manifest("2026.07.1", 5))
            .unwrap();
        assert_eq!(std::fs::read(&second).unwrap(), br#"{"2026.06": 2}"#);
        let old: BTreeMap<String, u64> =
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(
            old,
            BTreeMap::from([("2026.06".into(), 2), ("2026.07".into(), 5)])
        );
        // Nothing half-written stays beside it.
        let mut names: Vec<_> = std::fs::read_dir(&state)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["high-water-marks", "high-water-marks.json"]);
    }

    // rivet: verifies REQ-MARKSAPART-001
    #[test]
    fn names_that_are_no_marks_are_ignored_and_an_unreadable_folder_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state/high-water-marks");
        std::fs::create_dir_all(&dir).unwrap();
        for name in [
            ".DS_Store",
            "2026.07",
            "2026.07-",
            "2026.07-x",
            "-9",
            "2026.07-+9",
        ] {
            std::fs::write(dir.join(name), b"").unwrap();
        }
        let marks = HighWaterMarks::load(tmp.path()).unwrap();
        assert_eq!(marks.mark(manifest("2026.07.0", 1).layer.line()), None);
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::write(&dir, b"a file where the folder belongs").unwrap();
        assert!(matches!(
            HighWaterMarks::load(tmp.path()),
            Err(RollbackError::Io { .. })
        ));
    }

    // rivet: verifies REQ-MARKSAPART-001
    #[test]
    fn every_mark_of_the_older_file_becomes_an_entry_at_the_next_install() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        let file = state.join("high-water-marks.json");
        std::fs::write(&file, br#"{"2026.06": 7}"#).unwrap();
        HighWaterMarks::load(tmp.path())
            .unwrap()
            .advance(&manifest("2026.07.1", 5))
            .unwrap();
        // An older version now writes back what it read before.
        std::fs::write(&file, b"{}").unwrap();
        let now = HighWaterMarks::load(tmp.path()).unwrap();
        assert_eq!(now.mark(manifest("2026.06.0", 1).layer.line()), Some(7));
        assert_eq!(now.mark(manifest("2026.07.0", 1).layer.line()), Some(5));
    }

    // rivet: verifies REQ-MARKSAPART-001
    #[cfg(unix)]
    #[test]
    fn what_an_older_version_writes_at_the_last_moment_is_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let mut marks = HighWaterMarks::load(tmp.path()).unwrap();
        marks.advance(&manifest("2026.06.1", 2)).unwrap();
        let file = tmp.path().join("state/high-water-marks.json");
        marks
            .record(&manifest("2026.07.1", 5), &mut |step| {
                if step == Step::Replacing {
                    std::fs::write(&file, br#"{"2026.06": 2, "2026.08": 9}"#).unwrap();
                }
            })
            .unwrap();
        assert_eq!(marks.mark(manifest("2026.08.0", 1).layer.line()), Some(9));
        let now = HighWaterMarks::load(tmp.path()).unwrap();
        for (layer, mark) in [("2026.06.0", 2), ("2026.07.0", 5), ("2026.08.0", 9)] {
            assert_eq!(now.mark(manifest(layer, 1).layer.line()), Some(mark));
        }
        let mut names: Vec<_> = std::fs::read_dir(tmp.path().join("state"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["high-water-marks", "high-water-marks.json"]);
    }

    // rivet: verifies REQ-MARKSAPART-001
    #[test]
    fn an_install_that_ends_at_any_step_loses_no_mark() {
        // First the steps of a whole one: every flush comes before the
        // replacement, and what the older file held is flushed by then too.
        let start = || {
            let tmp = tempfile::tempdir().unwrap();
            let state = tmp.path().join("state");
            std::fs::create_dir_all(&state).unwrap();
            std::fs::write(
                state.join("high-water-marks.json"),
                br#"{"2026.05": 3, "2026.06": 7}"#,
            )
            .unwrap();
            tmp
        };
        let mut steps = Vec::new();
        HighWaterMarks::load(start().path())
            .unwrap()
            .record(&manifest("2026.07.1", 5), &mut |step| steps.push(step))
            .unwrap();
        assert_eq!(steps, [Step::Flushing, Step::Flushing, Step::Replacing]);

        for (last, step) in steps.iter().enumerate() {
            let tmp = start();
            let mut marks = HighWaterMarks::load(tmp.path()).unwrap();
            let mut at = 0;
            let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                marks.record(&manifest("2026.07.1", 5), &mut |_| {
                    assert!(at < last, "the process ends here");
                    at += 1;
                })
            }));
            assert!(ended.is_err());
            // The next install finds every mark; the new layer's as well,
            // because its entry was written before the first step.
            let next = HighWaterMarks::load(tmp.path()).unwrap();
            for (layer, mark) in [("2026.05.0", 3), ("2026.06.0", 7), ("2026.07.0", 5)] {
                assert_eq!(
                    next.mark(manifest(layer, 1).layer.line()),
                    Some(mark),
                    "{layer} after step {last}"
                );
            }
            // Once the replacement is due, the entries alone hold them all.
            if *step == Step::Replacing {
                std::fs::remove_file(tmp.path().join("state/high-water-marks.json")).unwrap();
                let entries = HighWaterMarks::load(tmp.path()).unwrap();
                assert_eq!(entries.marks, next.marks);
            }
        }
    }

    // rivet: verifies REQ-MARKSAPART-001
    #[cfg(unix)]
    #[test]
    fn what_an_older_version_left_half_written_at_the_last_moment_is_kept_and_named() {
        let tmp = tempfile::tempdir().unwrap();
        let mut marks = HighWaterMarks::load(tmp.path()).unwrap();
        marks.advance(&manifest("2026.06.1", 2)).unwrap();
        let file = tmp.path().join("state/high-water-marks.json");
        let err = marks
            .record(&manifest("2026.07.1", 5), &mut |step| {
                if step == Step::Replacing {
                    std::fs::write(&file, br#"{"2026.06": 2, "2026.0"#).unwrap();
                }
            })
            .unwrap_err();
        let RollbackError::Late { path, copy, .. } = err else {
            panic!("got: {err}");
        };
        assert_eq!(path, file.display().to_string());
        assert_eq!(std::fs::read(copy).unwrap(), br#"{"2026.06": 2, "2026.0"#);
        // The file itself is whole, and the next install goes on.
        let now = HighWaterMarks::load(tmp.path()).unwrap();
        assert_eq!(now.mark(manifest("2026.06.0", 1).layer.line()), Some(2));
        assert_eq!(now.mark(manifest("2026.07.0", 1).layer.line()), Some(5));
    }

    // rivet: verifies REQ-MARKSAPART-001
    #[test]
    fn an_entry_an_ended_install_left_is_flushed_by_the_next() {
        let tmp = tempfile::tempdir().unwrap();
        let mut marks = HighWaterMarks::load(tmp.path()).unwrap();
        marks.advance(&manifest("2026.07.1", 5)).unwrap();
        let mut steps = Vec::new();
        marks
            .record(&manifest("2026.07.1", 5), &mut |step| steps.push(step))
            .unwrap();
        assert_eq!(steps, [Step::Flushing]);
    }

    // rivet: verifies REQ-MARKSAPART-001
    #[cfg(unix)]
    #[test]
    fn only_a_file_system_that_cannot_flush_a_folder_is_excused() {
        use std::io::ErrorKind::*;
        assert!(cannot_flush_a_folder(InvalidInput) && cannot_flush_a_folder(Unsupported));
        for kind in [PermissionDenied, StorageFull, NotFound, Other] {
            assert!(!cannot_flush_a_folder(kind), "{kind:?}");
        }
    }

    // rivet: verifies REQ-MARKSAPART-001
    #[test]
    fn a_higher_mark_in_the_older_file_becomes_an_entry_beside_the_lower_one() {
        let tmp = tempfile::tempdir().unwrap();
        let mut marks = HighWaterMarks::load(tmp.path()).unwrap();
        marks.advance(&manifest("2026.07.0", 3)).unwrap();
        // An older varve accepts counter 9 of the same line.
        let file = tmp.path().join("state/high-water-marks.json");
        std::fs::write(&file, r#"{"2026.07": 9}"#).unwrap();
        let mut marks = HighWaterMarks::load(tmp.path()).unwrap();
        marks.advance(&manifest("2026.08.0", 1)).unwrap();
        // The entry alone carries the mark, without the older file.
        std::fs::remove_file(&file).unwrap();
        let marks = HighWaterMarks::load(tmp.path()).unwrap();
        assert_eq!(marks.mark(manifest("2026.07.0", 1).layer.line()), Some(9));
    }

    // rivet: verifies REQ-MARKSAPART-001
    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_flushed_is_an_error_unless_flushing_is_not_offered() {
        let tmp = tempfile::tempdir().unwrap();
        sync_dir(tmp.path()).unwrap();
        // Any other failure is reported, here a folder that is not there.
        let gone = tmp.path().join("gone");
        let said = sync_dir(&gone).unwrap_err().to_string();
        assert!(said.contains("gone"), "{said}");
        // A name with a NUL byte gives InvalidInput, as such a file system does.
        sync_dir(Path::new("no\0folder")).unwrap();
    }

    // rivet: verifies REQ-MARKSAPART-001
    #[test]
    fn an_older_file_that_is_still_being_written_is_waited_for() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        let file = state.join("high-water-marks.json");
        std::fs::write(&file, b"").unwrap();
        let marks = std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(100));
                std::fs::write(&file, br#"{"2026.06": 7}"#).unwrap();
            });
            HighWaterMarks::load(tmp.path()).unwrap()
        });
        assert_eq!(marks.mark(manifest("2026.06.0", 1).layer.line()), Some(7));
    }

    // rivet: verifies REQ-MARKSAPART-001
    #[test]
    fn the_older_file_gets_back_a_mark_it_lost() {
        let tmp = tempfile::tempdir().unwrap();
        let mut marks = HighWaterMarks::load(tmp.path()).unwrap();
        marks.advance(&manifest("2026.06.1", 7)).unwrap();
        let file = tmp.path().join("state/high-water-marks.json");
        std::fs::write(&file, b"{}").unwrap();
        marks.advance(&manifest("2026.07.1", 5)).unwrap();
        let old: BTreeMap<String, u64> =
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(
            old,
            BTreeMap::from([("2026.06".into(), 7), ("2026.07".into(), 5)])
        );
    }

    // rivet: verifies REQ-MARKSAPART-001
    #[cfg(unix)]
    #[test]
    fn an_entry_that_exists_is_not_opened_for_writing() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let mut marks = HighWaterMarks::load(tmp.path()).unwrap();
        marks.advance(&manifest("2026.07.1", 5)).unwrap();
        let entry = tmp.path().join("state/high-water-marks/2026.07-5");
        std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o444)).unwrap();
        marks.advance(&manifest("2026.07.1", 5)).unwrap();
    }

    // rivet: verifies REQ-ROLLBACK-001
    #[test]
    fn advance_never_lowers_a_mark() {
        let tmp = tempfile::tempdir().unwrap();
        let mut hwm = HighWaterMarks::load(tmp.path()).unwrap();
        hwm.advance(&manifest("2026.07.1", 5)).unwrap();
        hwm.advance(&manifest("2026.07.0", 2)).unwrap();
        assert_eq!(hwm.mark(manifest("2026.07.0", 2).layer.line()), Some(5));
    }

    // rivet: verifies REQ-ROLLBACK-001
    #[test]
    fn corrupt_state_is_an_error_not_a_reset() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::write(state_dir.join("high-water-marks.json"), b"{ nope").unwrap();
        // A silent reset would reopen the rollback window; refuse instead.
        assert!(matches!(
            HighWaterMarks::load(tmp.path()),
            Err(RollbackError::Corrupt { .. })
        ));
    }

    // rivet: verifies REQ-ROLLBACK-001
    #[test]
    fn epoch_day_arithmetic_matches_the_civil_calendar() {
        // ABSOLUTE anchors (differences would let constant-offset mutants
        // cancel), computed independently: epoch, leap days, century rules,
        // and year 0000 — the one reachable negative-era branch. Kills the
        // arithmetic mutants in the Hinnant algorithm.
        for (ts, days) in [
            ("1970-01-01T00:00:00Z", 0i64),
            ("1970-01-02T00:00:00Z", 1),
            ("1969-12-31T00:00:00Z", -1),
            ("2000-02-29T00:00:00Z", 11016),
            ("2026-08-07T00:00:00Z", 20672),
            ("2026-03-01T00:00:00Z", 20513),
            ("2024-02-29T00:00:00Z", 19782),
            ("2100-01-01T00:00:00Z", 47482),
            ("1900-03-01T00:00:00Z", -25508),
            ("2026-12-31T00:00:00Z", 20818),
            ("0000-03-01T00:00:00Z", -719468),
            ("0000-01-01T00:00:00Z", -719528),
            ("0000-02-29T00:00:00Z", -719469),
        ] {
            assert_eq!(epoch_days(ts), Some(days), "epoch_days({ts})");
        }
        // Out-of-range calendar fields are None, not a number.
        for bad in [
            "2026-13-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-01-32T00:00:00Z",
            "2026-01-00T00:00:00Z",
        ] {
            assert_eq!(epoch_days(bad), None, "{bad}");
        }
    }

    // rivet: verifies REQ-ROLLBACK-001
    #[test]
    fn epoch_days_enforces_the_exact_yyyy_mm_dd_t_shape() {
        // A bare 10-char date (no time) is valid; anything after must be 'T'.
        assert_eq!(epoch_days("2026-08-07"), Some(20672));
        assert_eq!(epoch_days("2026-08-07 00:00:00Z"), None, "space, not T");
        assert_eq!(epoch_days("2026-08-07X"), None, "non-T separator");
        // Field widths are exact; extra dash-fields rejected.
        for bad in [
            "2026-08-7T00:00:00Z",  // date part only 9 chars -> len != 10
            "2026X08-07T00:00:00Z", // dash-at-4 missing
            "2026-08X07T00:00:00Z", // dash-at-7 missing
            "202608-07T00:00:00Z",  // shifted, both dashes wrong
        ] {
            assert_eq!(epoch_days(bad), None, "{bad}");
        }
    }

    // rivet: verifies REQ-ROLLBACK-001
    #[test]
    fn epoch_days_applies_the_full_gregorian_leap_rule() {
        // Feb 29 valid only on real leap years — exercises %4, %100, %400
        // independently so no single leap-condition mutant survives.
        assert!(epoch_days("2024-02-29T00:00:00Z").is_some(), "2024 %4 leap");
        assert_eq!(epoch_days("2023-02-29T00:00:00Z"), None, "2023 non-leap");
        assert_eq!(
            epoch_days("1900-02-29T00:00:00Z"),
            None,
            "1900 %100 non-leap"
        );
        assert!(
            epoch_days("2000-02-29T00:00:00Z").is_some(),
            "2000 %400 leap"
        );
        // And Feb 28 is always valid, Feb 30 never.
        assert!(epoch_days("2023-02-28T00:00:00Z").is_some());
        assert_eq!(epoch_days("2024-02-30T00:00:00Z"), None);
        // 30-day month boundary.
        assert!(epoch_days("2026-04-30T00:00:00Z").is_some());
        assert_eq!(epoch_days("2026-04-31T00:00:00Z"), None, "April has 30");
    }

    // rivet: verifies REQ-ROLLBACK-001
    #[test]
    fn staleness_threshold_boundary_is_strictly_greater_than() {
        // Exactly at the threshold: quiet. One past: warn.
        assert_eq!(
            staleness_warning("2026-07-01T00:00:00Z", "2026-07-31T00:00:00Z", 30),
            None
        );
        assert_eq!(
            staleness_warning("2026-07-01T00:00:00Z", "2026-08-01T00:00:00Z", 30),
            Some(31)
        );
    }

    // rivet: verifies REQ-ROLLBACK-001
    #[test]
    fn an_unreadable_state_file_is_an_io_error_not_first_contact() {
        // A directory where the state file should be: reading errors with
        // something other than NotFound — must surface, never silently
        // reset the marks (that would reopen the rollback window).
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("state/high-water-marks.json")).unwrap();
        assert!(matches!(
            HighWaterMarks::load(tmp.path()),
            Err(RollbackError::Io { .. })
        ));
    }

    // rivet: verifies REQ-ROLLBACK-001
    #[test]
    fn staleness_is_a_pure_function_of_issued_at_now_and_threshold() {
        // 100 days old, threshold 90: warn with the age.
        assert_eq!(
            staleness_warning("2026-04-01T00:00:00Z", "2026-07-10T00:00:00Z", 90),
            Some(100)
        );
        // 10 days old, threshold 90: quiet.
        assert_eq!(
            staleness_warning("2026-06-30T00:00:00Z", "2026-07-10T00:00:00Z", 90),
            None
        );
        // Unparseable issued-at: warn conservatively? No — the manifest
        // parser already rejected it; here both inputs are trusted RFC 3339.
        // Clock skew (issued-at in the future) is quiet, not negative-aged.
        assert_eq!(
            staleness_warning("2026-08-01T00:00:00Z", "2026-07-10T00:00:00Z", 90),
            None
        );
    }
}

#[cfg(test)]
mod first_contact_tests {
    use super::*;

    use crate::manifest::{LayerManifest, fixtures};

    fn manifest(layer: &str, counter: u64) -> LayerManifest {
        LayerManifest::parse(&fixtures::manifest(
            layer,
            "qualified",
            counter,
            "2026-07-31T09:14:00Z",
        ))
        .unwrap()
    }

    /// A fresh client, no marks file, nothing recorded — the state every new
    /// machine starts in.
    fn fresh() -> (tempfile::TempDir, HighWaterMarks) {
        let tmp = tempfile::tempdir().unwrap();
        let hwm = HighWaterMarks::load(tmp.path()).unwrap();
        (tmp, hwm)
    }

    fn with_mark(line: &str, counter: u64) -> (tempfile::TempDir, HighWaterMarks) {
        let tmp = tempfile::tempdir().unwrap();
        let mut hwm = HighWaterMarks::load(tmp.path()).unwrap();
        hwm.advance(&manifest(&format!("{line}.{counter}"), counter))
            .unwrap();
        (tmp, hwm)
    }

    /// The hole this closes. A consumer with no history accepted ANY counter,
    /// because there was nothing to compare against — the one moment the
    /// anti-rollback property protects nobody, and the moment an attacker
    /// picks. A fresh checkout, a new CI runner, a new machine: every one is a
    /// first contact, so "first contact is rare" is false in exactly the
    /// environments varve is built for.
    // rivet: verifies REQ-FIRSTCONTACT-001
    #[test]
    fn a_first_contact_below_the_signed_floor_is_refused() {
        let (_t, hwm) = fresh();
        // No mark for this line at all.
        assert_eq!(
            hwm.check(&manifest("2026.07.2", 2)),
            RollbackVerdict::Accept
        );
        // With a realm-stated floor, the same layer is refused.
        match hwm.check_with_floor(&manifest("2026.07.2", 2), Some(5)) {
            RollbackVerdict::BelowFloor {
                line,
                presented,
                floor,
            } => {
                assert_eq!(line, "2026.07");
                assert_eq!(presented, 2);
                assert_eq!(floor, 5);
            }
            other => panic!("expected BelowFloor, got {other:?}"),
        }
    }

    // rivet: verifies REQ-FIRSTCONTACT-001
    #[test]
    fn a_first_contact_at_or_above_the_floor_is_accepted() {
        let (_t, hwm) = fresh();
        assert_eq!(
            hwm.check_with_floor(&manifest("2026.07.5", 5), Some(5)),
            RollbackVerdict::Accept
        );
        assert_eq!(
            hwm.check_with_floor(&manifest("2026.07.9", 9), Some(5)),
            RollbackVerdict::Accept
        );
    }

    /// The floor raises the bottom for someone with no history. It must never
    /// LOWER it for someone who has one: a consumer who has accepted counter 9
    /// cannot be walked back to a realm-stated floor of 3.
    // rivet: verifies REQ-FIRSTCONTACT-001
    #[test]
    fn a_floor_below_a_recorded_mark_does_not_reopen_the_window() {
        let (_t, hwm) = with_mark("2026.07", 9);
        match hwm.check_with_floor(&manifest("2026.07.3", 3), Some(3)) {
            RollbackVerdict::Rollback { high_water, .. } => assert_eq!(high_water, 9),
            other => panic!("the local mark must still win: {other:?}"),
        }
    }

    /// A line with no stated floor behaves exactly as before, so a realm that
    /// has not adopted this keeps working.
    // rivet: verifies REQ-FIRSTCONTACT-001
    #[test]
    fn a_line_with_no_stated_floor_is_unchanged() {
        let (_t, hwm) = fresh();
        assert_eq!(
            hwm.check_with_floor(&manifest("2026.07.0", 0), None),
            RollbackVerdict::Accept
        );
        assert_eq!(
            hwm.check(&manifest("2026.07.0", 0)),
            hwm.check_with_floor(&manifest("2026.07.0", 0), None)
        );
    }

    /// A floor of zero is not protection, and must not read as if it were —
    /// it accepts everything, which is what an attacker would choose if they
    /// could pick the number. (They cannot: the floor is only read from a
    /// line-status already verified against the realm root.)
    // rivet: verifies REQ-FIRSTCONTACT-001
    #[test]
    fn a_floor_of_zero_accepts_everything_exactly_as_no_floor_does() {
        let (_t, hwm) = fresh();
        assert_eq!(
            hwm.check_with_floor(&manifest("2026.07.0", 0), Some(0)),
            RollbackVerdict::Accept
        );
    }

    /// The floor is per LINE. A floor learned for one line must not silently
    /// govern another — lines advance independently.
    // rivet: verifies REQ-FIRSTCONTACT-001
    #[test]
    fn the_floor_applies_to_the_line_it_was_stated_for() {
        let (_t, hwm) = with_mark("2026.07", 9);
        // A different line has no mark, so the floor governs it.
        match hwm.check_with_floor(&manifest("2026.08.1", 1), Some(4)) {
            RollbackVerdict::BelowFloor { line, .. } => assert_eq!(line, "2026.08"),
            other => panic!("{other:?}"),
        }
    }
}
