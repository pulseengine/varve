# Changelog

## v0.49.0

*varve no longer forgets the highest layer it has accepted when installs overlap.
A new check says whether several projects build with identical tools, and
`varve status` says what each known problem is.*

### Added

- **Do several projects build with identical tools?** `varve
  record-toolchain` writes down, inside a build, which binary each tool is at
  that moment, and `varve compare-toolchains` compares those records (REQ-PINCHECK-001).
  It fails for a tool downloaded beside the layer, for one taken from PATH and
  for anything that could not be determined. A difference can be accepted with
  a reason and an expiry date.

  **It covers only whether the tools are identical.** It does NOT check whether
  a layer was withdrawn or has known problems, and every run that gets past
  its arguments says so.

### Changed

- **`varve status` says what a known problem is** (REQ-KPSHOW-001). It used to
  print only how many there are. It now lists id, severity, title, condition,
  workaround and mitigation, most severe first, and `--json` carries them as
  `problems`. The line with the count reads differently, and with none it says
  "none found in the data on this machine from" a date. The exit code does not
  change. An empty workaround no longer counts as one.
- `varve status` prints "not yanked in the data on this machine from" a date
  instead of a bare "not yanked". It does not ask the registry, so that data
  can be out of date.
- `varve status | grep -q …` no longer ends in exit 101 when the reader closes
  the pipe early.
- `varve sign-status` warns about a line of a known problem that would run into
  the next one where lines are joined.

### Fixed

- Two `varve install` runs at the same time keep each other's high-water marks,
  and one install with an included layer and an override records all of them
  (REQ-MARKSAPART-001). Each accepted counter is now an entry of its own under
  `state/high-water-marks/`. `state/high-water-marks.json` is still read and
  written, but it can lack a counter that only an entry holds, and older versions
  do not read entries. **Once this version has installed in a folder, don't use an
  older varve there again.** Lowering a mark by hand now takes both; see
  `varve docs recovery`.
- `varve install` no longer reports success for a layer that `varve verify`
  refuses as below its line's high-water mark (REQ-INSTALLVERIFY-001). It
  compared once, before fetching, so a newer layer of the line accepted
  meanwhile, by another install or as an included layer or an override of the
  same one, went unnoticed. Such an install now ends with exit code 1.

  **This can stop a project that v0.48.5 installed.** (a) The pinned layer is
  named without a digest, and an override or an included layer of the same line
  is newer. The first install says `the layer verifies, but the pin resolves to a
  STALE layer: … presents counter … while the … line's high-water mark is …`, a
  repeated one `rollback refused: layer presents counter … but the … line's
  high-water mark is …`. Pin the newer layer, or name the pinned one by digest;
  that is accepted if the line's signed status supports it; that status can be
  out of date. (b) An override is
  older than an included layer of the same line. The message starts with
  `override <tool>: layer …`. A digest does not help; move the override to a newer
  layer.
- The message about a damaged `state/high-water-marks.json` names the command
  that leads out.

### What may change for you

- Several accounts sharing one folder: `state/high-water-marks.json` is now
  replaced, not written in place, so it and the new `state/high-water-marks/` get
  the permissions the installing account's umask gives. An account that cannot
  write there gets `error: io error at …/state/high-water-marks…: Permission denied`
  and exit code 1. With a closed `state` folder and an open file, v0.48.5 still
  worked; this version stops. The layer may already be in the folder then, without
  its counter: repair the permissions and install again. Give each account write access to the `state` folder and run
  varve with a umask that lets the others in, 002 for a group, or give each account
  a folder of its own with `VARVE_ROOT`. Everybody who can write to this folder can
  also change what varve remembers.

### Internal

- The five required fuzz checks share one build (REQ-FUZZBUILD-001). Each
  used to compile the same dependencies: on the run measured, 1,856 s of run
  steps held 305 s of fuzzing. The checks, targets and fuzzing time are
  unchanged. A check is red if the build did not succeed, if its binary is not
  the one this run built, or if it does not find a planted crash first.
  `fuzz/Cargo.lock` is committed, so a new upstream release no longer changes
  what the checks build. The nightly run on main keeps the inputs it finds, at
  most 5,000 a target; they used to be discarded.
- Every cargo call in CI and in `tools/` scripts that resolves dependencies
  carries `--locked`, including the release, deposit and system-test jobs, and
  `cargo deny` audits `fuzz/Cargo.lock` as well as the root lock
  (REQ-LOCKED-001). A test finds the lockfiles and cargo calls from the tree
  and fails on one that is not locked, not committed or not audited.
- The full mutation round runs on the pull request and is not repeated on main,
  and at most four shards run at once (REQ-MUTATE-004). The release and
  the publishing of the crates stop unless the tagged content is the content a
  complete green round ran on; see `docs/releasing.md`.
- CI and the release build use Rust 1.100.0 by name instead of the newest stable
  release. A job no rule requires runs clippy with the newest one.

## v0.48.5 — 2026-12-23

*On Linux, `install.sh` and `varve self-update` install a varve that does not
depend on the glibc of the machine.*

A patch release from v0.48.4 with these two fixes. The release files are built
as before.

### Fixed

- **`install.sh` installs a varve that starts on every Linux.** It took the
  gnu build, which needs glibc 2.38 on x86_64 and 2.39 on aarch64 (v0.48.4;
  on aarch64 since v0.48.0), so it did not start on Ubuntu 22.04, Debian 12
  or RHEL 9. It now takes the statically linked musl build, and the gnu one
  only for releases that have no other (#443). The gnu archives themselves
  are unchanged: for a manual download on such a system, take the musl
  archive.
- **`varve self-update` takes the static build on Linux too, and starts the
  new varve once before it replaces the old one.** If it does not start, the
  update fails and nothing is replaced (#443). The varve that runs decides
  this, so v0.48.4 and earlier still fetch the gnu build: on a system with
  an older glibc, update those with `install.sh`. The new file has to start
  beside the target, so `--to` no longer works on a noexec mount.

## v0.48.4 — 2026-12-18

*Every HTTPS connection varve opens offers the hybrid post-quantum key
exchange X25519MLKEM768 first. A release can be built on every target before
it is tagged.*

A patch release, cut on the maintainer's decision of 2026-12-18. It adds two
requirements, REQ-PQCTLS-001 and REQ-RELDRYRUN-001, both moved here from
v0.49.0.

### Security

- **varve's HTTPS clients use aws-lc-rs and offer X25519MLKEM768 first.**
  Registry pulls, line indexes, line status and self-update negotiated
  X25519 alone, because ureq chose the ring provider, which has no ML-KEM
  group. A server that does not offer the hybrid group still gets a classical
  handshake (#438).

### Changed

- **Building from source now compiles aws-lc-sys, which needs a C
  compiler.** Measured on aarch64-apple-darwin: a clean
  build goes from 195 s to 214 s, `varve` from 11,749,424 to 13,776,048 bytes
  and `varve-producer` from 10,069,504 to 12,096,320 bytes (#438).
- **`install.sh` installs the release it was downloaded from.** A script
  fetched from `releases/download/<tag>/install.sh` used to install the
  latest release. `VARVE_VERSION` and `--version` still override it. The
  scripts of v0.48.3 and earlier are unstamped (#426).

### Internal

- `release.yml` takes `dry_run` and `ref`: it builds all five targets at a
  commit already on main and runs no job that writes, signs or publishes
  (#440). The build jobs check out the commit the guard checked, not `ref` a
  second time.
- Hosted macOS runs after merge and nightly instead of gating pull requests,
  and a failure or a missing runner opens an issue (#436).
- The coverage job retries its artifact download once (#435).

### Review

An independent review of v0.48.3..b31a66ae (VER-REVIEW-V0-48-4) found no
defect that breaks a tag-push release or ships a classical-only client. It
found two medium and six smaller defects, all fixed in this release.

### Known limits

- The tools varve runs, and `gh`, `oras`, `curl` and `cosign` where varve or
  `install.sh` call them, choose their own TLS settings.
- ring is still compiled in through wsc 0.11.0. No varve connection uses it.

### What would prove this release wrong

A varve 0.48.4 registry pull or self-update whose TLS ClientHello does not
list X25519MLKEM768 first.

## v0.48.3 — 2026-12-10

*The producer scan compares only tags named like an upstream's newest
release, so a naming scheme the upstream has left never wins.*

A patch release, cut on the maintainer's decision of 2026-12-10. It fixes a
regression in v0.48.2. It adds no requirement and moves none.

### Fixed

- **`varve-producer scan` in v0.48.2 proposed binaryen 1.39.1.** v0.48.2
  ranks every stable tag that parses as a version. binaryen tags its releases
  `version_134.a`, which does not parse, and still lists `1.39.1` from 2019,
  so the scan proposed moving every binaryen payload down to it. The scan now
  compares only stable tags that share the newest published stable tag's text
  before its first digit (`v` for wasmtime, `version_` for binaryen). Run on
  the real manifests, wasm-layers goes from 14 proposals to 1 and
  pulseengine-layers' 9 are unchanged (#432). Do not pin v0.48.2 as a
  realm's scanner.

## v0.48.2 — 2026-12-09

*The producer scan answers with an upstream's highest stable release, not
GitHub's "latest" release, so it no longer proposes a downgrade when an older
line is patched last. serde_json moves to 1.0.157 for three advisories.*

A patch release, cut on the maintainer's decision of 2026-12-08. It ships
fixes merged since v0.48.1. It adds no requirement and moves none.

### Fixed

- **`varve-producer scan` proposed a downgrade.** It asked GitHub for the
  release marked "latest", which is whichever release was published last.
  When wasmtime patched several lines on the same day, "latest" was v48.0.11
  and the scan proposed moving a pin of 51.0.0 down to it. The scan now lists
  up to 100 releases, skips drafts, and takes the highest stable tag. It never
  proposes a release that is not newer than the pin, and the same version
  spelled with and without a leading `v` is not a move (#428).

### Security

- **serde_json 1.0.154 to 1.0.157** for RUSTSEC-2026-0649, RUSTSEC-2026-0650
  and RUSTSEC-2026-0659 (#429).
- **serde 1.0.229 to 1.0.230.** 1.0.229 was yanked on crates.io on
  2026-12-08, and `cargo deny` refuses a yanked crate in the lockfile (#430).

### Internal

- The mutation gate splits the varve-core export shard in two, and the
  report job carries the fork guard (#425, #427).

## v0.48.1 — 2026-12-02

*`varve verify` no longer reports a `--platform` install as tampered, and the
install record can no longer narrow what it checks. The producer scan reports
a prerelease-only upstream instead of failing, and `varve --help` is grouped
by task.*

A patch release, cut on the maintainer's decision of 2026-12-01. It ships
fixes merged since v0.48.0. It adds no requirement and moves none.

### Upgrading: behaviour that changes

- **`varve run` and shims refuse a layer installed for another platform.**
  A store filled with `varve install --platform <other>` can still be verified
  and exported, but nothing from it is dispatched on this machine.
  Before, a Linux toolchain installed on a Mac was started and failed in
  the OS loader, or ran under emulation (#419).
- **`varve --help` is grouped by task** (Layers, Inspect, Run, Export,
  Producer, Admin, Help) and wraps to the terminal, capped at 100 columns.
  `-h` is compact and `--help` adds examples. Each command's summary is one
  phrase of at most 60 characters. Requirement ids no longer appear in
  command or option help (#414, #417). A script that parsed the old flat
  subcommand list must read the new layout.
- **`varve-producer scan --json` gains `prerelease_only`** on each moved
  payload (#417).

### Fixed

- **`varve verify` after `varve install --platform <other>`** reported
  "its bytes were altered" about untouched bytes (#418, a regression of #189).
  v0.40.0 recorded the platform an install was made for, but only one export
  path and varve-serve read it. `verify`, `verify --all`, override layers,
  composed layers and the composition walk still used the host. All 11 call
  sites now use the recorded platform (#419).
- **The install record could narrow what `verify` checks.** The record is
  unsigned local state, and filtering by it alone could skip a host-only
  tool. Someone able to rewrite the record could then alter that tool, and
  `verify` passed. `verify` now hashes every payload file on disk whose path
  no checked entry claims. It refuses bytes that are none of the layer's
  signed builds for that path (#419, found by an automated security review
  of the fix's first commit).
- **A layer recorded for another platform no longer dispatches.** `run` and
  shims refuse a tool from a pinned or composed layer that was installed for
  another platform. Without this, a rewritten record let another platform's
  signed build pass verify and run on this host. `varve-serve context`,
  which runs the composition's tools, likewise refuses when any of its
  layers is recorded for another platform, not only the pinned one (#419).
- **`export-*` and varve-serve check each composed layer for its own
  record.** After a host install followed by `install --platform`, the root
  and an include already in the store are recorded for different platforms,
  and export-bazel reported the include's untouched bytes as altered (#419).
- **`varve-producer scan` on an upstream with only prereleases** failed the
  whole scan: GitHub's "latest release" skips prereleases and answered
  "release not found". The scan now reports such a payload with its newest
  prerelease, `prerelease_only: true`. It is never auto-bumped and is routed
  to a person (#417). The wasm-layers scan had failed on every run from
  2026-11-29.

### CI, supply chain and hygiene

- RUSTSEC-2026-0620 (curve25519-dalek AVX-512 backend, reached through
  pgp 0.21.1) is ignored in `deny.toml`. That backend builds only on nightly
  with an AVX-512 CPU, and varve builds on stable. The ignore expires on
  2027-02-22, or sooner when a pgp release moves to curve25519-dalek 5.1
  (#416).
- pin-project-lite moves from 0.2.17 to 0.2.19. Its maintainer yanked
  0.2.14 to 0.2.18 after 0.2.19 fixed macro parsing that could bypass its
  drop-guarantee checks, and the yank turned `cargo deny` red on main (#424).
- Scheduled mutation shards get 150 minutes instead of 90 (#408).
- The coverage artifact rehearsal waits until its upload is listed and
  downloads with a token (#410). This narrowed a race that turned main red
  but did not close it: the download failed again on #419 with the artifact
  already listed (#421, open).
- `varve docs ci` gains "A runner image that already has the tools": put
  the layer's shims first on `PATH` so a preinstalled binary does not fail
  `verify` (REQ-SHADOW-001), reported by spar. `varve docs verify` and
  `verify --help` say what verify checks now that it reads the install
  record.
- Two v0.31.0 SBOMs committed by mistake, with absolute local paths, are
  removed, and generated `*.cdx.json` files are ignored (#415).

### Independent review

#419 had two reviews: an automated security review of its first commit,
and then an independent fresh-context review of the first two commits. The
second review was given the diff and a threat model (write access to the
store, no signing key), not the author's conclusions. It confirmed three
findings with reproductions:
- dispatch ignored the install record that verify obeyed;
- a composed layer was checked for the root's platform, a false tamper
  report;
- a stale safety claim in the code.

All three are fixed in #419, and each fix has a test that fails without it.
The review also confirmed a fourth gap that predates this release: a file
in a layer's `bin/` that no signed entry names is dispatched and never
verified. It is filed as #420 and is not fixed here.

### Known limits

* `varve verify` does not see a file added to a layer's `bin/` under a name
  the signed manifest never declares, and dispatch runs it (#420).
* A release's `install.sh` installs the newest release, not its own:
  `releases/download/v0.47.0/install.sh | sh` installs 0.48.1 (reported by
  spar). Pass `--version` or set `VARVE_VERSION` to pin (#422).
* The coverage job's artifact rehearsal can still fail on an upload that is
  already listed (#421). The check is advisory; no test result depends on it.

### Falsification

This release is wrong if any of these is observed in the field:

* `varve verify` (plain, `--all`, or through an override or a composed layer)
  reports altered bytes on a store installed with `--platform` whose payloads
  nobody changed;
* `varve verify` exits 0 on a store where a payload file at a path the layer's
  signed manifest names holds bytes that are none of the layer's signed
  builds for that path, whatever the install record says;
* `varve run` or a shim starts a tool from a layer whose install record
  names another platform than the machine it runs on;
* `varve-producer scan` fails, or marks a payload `auto_bumpable`, because
  its upstream has published only prereleases.

## v0.48.0 — 2026-11-25

*A store can seed another store with no network, a project can pin one tool
at another verified version and every view says MIXED, one command can run
with one tool swapped, and the covalent realm ships in the realms file.*

Scope chosen by the maintainer (the lean cut): REQ-SEED-001 (#354),
REQ-OVERRIDE-001 and DD-043 (#368), REQ-RUNWITH-001 (#372), the release
signing fix (#369), the gate fixes from the v0.47.0 potency audit (#371,
#352), the fork guard (#370, #377), the Ubuntu pin and the covalent realm
(#373), `varve outdated` wording (#376, #375) and the fixes from the v0.48.0
clean-room review (#383). The 14 requirements planned for v0.48.0 that were
not chosen moved to v0.49.0.

### Upgrading: behaviour that changes

- **No Intel macOS build.** The x86_64-apple-darwin release archive is gone
  (#390; the owner's decision of 2026-11-20). `install.sh` on Darwin/x86_64
  exits with an error that names the triple and offers `cargo install varve`;
  it refuses even with `--version v0.47.0`, so a user pinning an older
  release on Intel downloads that archive directly. Five targets remain.
- **A layer with no build for this host says so.** `varve which`, a shim and
  a `tools = [...]` pin now report `tool 'X' has no build for <triple> in
  layer L (it is built for: …)` where they said the tool was not part of the
  layer, and `varve install` prints a note naming each missing build (#390,
  REQ-PLATFORM-001).
- **A varve before this release refuses a pin that uses
  `[toolchain.override.<tool>]`**, because the toolchain table refuses
  unknown keys. That is deliberate: an older varve would otherwise run the
  pinned tool where the project asked for another.

### Added

- `varve seed <DIR>` writes the layers this store has installed into a
  directory another store installs from, with no network and no registry
  credential: one OCI layout per layer, in the form a realm's `mirrors` entry
  accepts. By default the pinned layer and every layer it composes; a
  composed layer that is not installed refuses and is named. Bytes are copied,
  never re-encoded, and no absolute path from the source store reaches the
  seed. A store that has installed the line before installs from it and
  verifies every manifest and blob against the realm root; a store that never
  installed the line still makes first contact through the realm's primary
  registry, and the refusal names the root layer's line (REQ-SEED-001).
  Limits: the primary is always tried first, so a registry that drops packets
  instead of refusing them delays the fallback; with a high-water mark
  present, the seed's line-status is not read.
- `[toolchain.override.<tool>]` with `layer` and `digest` pins one tool at
  another verified layer of the same realm. The override layer is installed
  and verified like the pin (signed manifest against the realm root, the
  digest in full, the line's high-water mark, its includes), also when it is
  already in the store. Install and resolve refuse, before any fetch or exec:
  a tool the pinned composition lacks, a tool the override layer lacks, an
  override of an override, an override naming another layer of the pin's own
  line, and a digest that does not match. `varve status`, `which`, `verify`,
  `run`, export stamps (`+mixed`), `check-attestation` and `varve-serve`
  report the toolchain as MIXED (REQ-OVERRIDE-001, DD-043). Limits stated in
  DD-043 and `cmd-status.md`: `VARVE_LAYER` and the attestation's `layer`
  field still name the pinned layer, and a yanked override layer is not yet
  reported (#381, v0.49.0).
- `varve run --with <tool>@<version> -- <command>` runs one command with one
  tool resolved to the installed layer that ships that version, and every
  other tool from the pin. Only layers already installed from the pin's
  realm count; `--with` never fetches, and nothing persists. Wrappers are
  one-line shebang scripts in a private 0700 directory whose ancestors are
  checked, so no shell reads them and ambient state can only make varve
  refuse. Signal handling and exit codes are documented in `varve docs run`
  (REQ-RUNWITH-001). Limits stated there: ACLs on ancestor directories are
  not checked, and a signal varve does not catch can leave the directory
  behind, holding no lock.
- The covalent realm is published in `varve-realms.toml`: registry
  `oci://ghcr.io/pulseengine/covalent-layers` and the trust root of
  covalent-layers' `realm-root.pub` (#373). Covalent composes the
  pulseengine and pulseengine-wasm realms by digest.

### Fixed

- `varve outdated` no longer calls a pin the newest layer when the signed
  line-index does not list the pin; it says the index lists nothing newer,
  does not list the pin, and names its newest entry. `--json` gains
  `pin_listed` (#376, fixing #375).
- `varve run --with` refuses on Linux a wrapper whose first line is longer
  than 127 bytes, before creating anything: kernels before 5.1 read 128 bytes
  of a shebang and truncate silently, so a long TMPDIR could cut the
  interpreter path to a name another user can create in `/tmp`. macOS keeps
  255 (#383).
- `varve install` of an override layer that is already in the store checks
  its line's high-water mark, as `verify` did (#383).
- `install.sh` selects `aarch64-apple-darwin` for a shell running under
  Rosetta 2 on Apple silicon, which reports `x86_64`; it used to refuse it
  as an Intel Mac. A native x86_64 process is still refused (#397).

### CI and release machinery

- `release.yml` fails the run when no key can sign `SHA256SUMS.txt`'s DSSE
  envelope, before the release is created; it used to warn and exit 0. No
  released version was affected (#369, #366). A test guards the step (#383).
- On `pull_request`, a job runs on the self-hosted pool only when the head
  repository is this one; a fork PR, including one from a deleted fork,
  runs on a hosted runner (#370). The two `changes` jobs, which ran the PR's
  own `detect-changes.sh` on the pool for every PR, were missed by #370 and
  are guarded by #377, found by the v0.48.0 clean-room review.
  `no_pull_request_job_reaches_the_pool_without_the_fork_guard` fails on any
  unguarded self-hosted `runs-on` in a PR workflow. Since #397 it parses each
  workflow as YAML, so a block-list or map `runs-on`, a runner supplied by the
  job matrix and every spelling of the `pull_request` trigger are covered.
- The gate bypasses recorded by the v0.47.0 potency audit (#352) are closed,
  each with a control that failed before the fix (#371): no PR workflow value
  may read `vars.` or `secrets.`; a failing `git grep` in
  `detect-changes.sh` runs everything; a `-f` that appears only in a comment
  no longer counts as mutation-gated; a shard fails on any MISSED line. #383
  extends `no-key-on-disk.sh` to quoted bindings, `>file` with no space, a
  secret piped into a file and `secrets['X']`, adds `gate-probe.yml` to the
  PR-workflow scan, and makes `detect-changes.sh` read paths with
  `--no-renames`, so code moved to a Markdown path is not docs-only.
- Hosted jobs and the release matrix are pinned to `ubuntu-24.04` ahead of
  GitHub moving `ubuntu-latest` to 26.04, which would also have moved the
  glibc the Linux release binaries link against (#373).
- CI's workspace `cargo test` and `cargo llvm-cov` run with
  `--no-fail-fast`, so one failing target cannot hide another; a test fails
  on any workspace run without it (#389).
- Routine Dependabot version updates are paused under the fleet CI hold;
  security updates are unaffected (#393).

### Independent review

Two fresh-context, refute-framed reviews cover the whole scope.

* **VER-REVIEW-V0-48-0** (#354, #368-#373, at c7ad6ea7, read-only: the disk
  was saturated): one claim refuted, the fork guard (#370), whose `changes`
  jobs still ran PR code on the pool, fixed test-first in #377. Seed,
  override, `run --with` and the gate fixes partial, confirmed after #383;
  the DSSE step and the Ubuntu pin confirmed. Four findings moved to v0.49.0
  as stated limits: #378, #379, #380, #381.
* **VER-REVIEW-V0-48-0-B** (#376, #377, #383, #389, #390, at 47ba6014): none
  refuted; `--no-renames`, the override reinstall check, the three guard
  tests and `--no-fail-fast` confirmed, no regression. Of 12 planted faults,
  9 turned a test red; the 3 that stayed green (a block-list `runs-on`, the
  `outdated` call site, the `run --with` pre-create check) led to #397 for
  the first two and #380 for the third. Further findings filed: #398, #399,
  #400, #401.

### Gate potency

Audited before tagging over the 22 required checks, with a violation beside a
clean run each time.

* **5 potent this cycle:**
  - both `fmt · clippy · test` legs: #383's tests-only head went red in the
    test step, and the second review's 9 red controls are tests in this job
    (the fork-guard scan, the PR-gate scan, the DSSE guard, `--no-fail-fast`,
    `detect-changes`, the override and seed guards, `outdated`'s wording);
  - `no signing key on disk`: the second review's control and #383's
    tests-only head both turned its self-test red;
  - `rivet validate · release plan`: a dangling `verifies` link fails
    `rivet validate`, and a `verified` requirement with no evidence fails the
    trace gate (local, CI's commands);
  - `cargo mutants`: the verdict fails on a MISSED line and on an empty log
    (local, `tools/mutants-verdict.py`). The shards themselves were not
    controlled.
* **17 unproven this cycle:** MSRV, cargo deny, corrosion, coverage, SMT,
  the five fuzz targets, the installer-shadow check, the five system tests
  and script portability.
* **Weaker than they look:** the fork guard lives in a file a fork PR can
  edit, so the boundary against a hostile fork is the org's runner policy
  (pulseengine/warte#35); `no-key-on-disk.sh` is a denylist (#398); the
  required `coverage` job's artifact round-trip fails on every re-run of that
  job, since it downloads by name and gets the first attempt's file (#402,
  seen on #397); `run_with`'s hard-link test flakes with ETXTBSY (#400).

### Known limits

* **A MIXED toolchain still names the pinned layer** in `VARVE_LAYER`, the
  attestation statement's `layer` field and `varve outdated` (#378). A
  yanked override layer is reported by no command, and `varve status` exits
  0 (#381).
* **`run --with`** checks TMPDIR's ancestors by mode bits only, so a macOS
  ACL is not seen (#379), and a signal varve does not catch can leave the
  private directory behind, holding no lock. Its wiring in `main.rs` is not
  under the mutation gate (#380).
* **Seed:** the realm's primary registry is always tried first, so one that
  drops packets delays the fallback; with a high-water mark present, the
  seed's line-status is not read.
* **`varve outdated`** decides whether the index lists the pin by layer id,
  not digest (#399).
* **Intel macOS:** `varve self-update` on a v0.47.0 Intel Mac gets a generic
  "no asset for platform" error, not the named one `install.sh` gives (#401).

### Falsification

This release is wrong if any of these is observed in the field:

* a project with `[toolchain.override.<tool>]` runs that tool from a layer
  whose manifest digest is not the pinned digest, whose envelope fails the
  realm root, or whose counter is below its line's high-water mark;
* `varve status`, `which`, `verify`, `run`, an export stamp, `check-attestation`
  or `varve-serve` reports such a toolchain without MIXED (or `+mixed`);
* `varve run --with` fetches anything, runs a version no installed layer's
  signed manifest declares for this platform, or leaves `varve.toml`, the
  store, the anti-rollback marks or the project changed;
* a store installs a layer from a seed whose manifest or blob fails the realm
  root, or a store that never installed the line takes first contact from a
  seed or mirror;
* a varve release is published without `SHA256SUMS.txt.dsse.json`;
* a `pull_request` job from a fork, or from a deleted fork, runs on the
  self-hosted pool;
* `varve outdated` calls a pin the newest layer when the signed index does
  not list it.

## v0.47.0 — 2026-11-11

*Every ingestion proof is bound to the release it is deposited for, a
PGP-signed digest list is its own proof rung, and a shim may hand a tool the
layer does not carry to PATH when the user's own config says so.*

Scope chosen by the maintainer on 2026-11-07 (the lean cut): #331, #333,
#246, #234, REQ-AGENTDOCS-005, REQ-SIGNEDSUMS-001 and clause 1 of
REQ-VERIFYPAR-001; #286 was already fixed in v0.44.0. Added since: the
release binding of every proof (#350), and shim passthrough (#349, #351),
moved into v0.47.0 on 2026-11-11 because its code was already on main. The
12 requirements planned for v0.47.0 that were not chosen moved to v0.48.0.

### Upgrading: behaviour that changes

- **Pinned upstreams must sign from their release tag** for the cosign rung.
  ordeal v0.36.1, loom v1.5.1 and kiln v0.7.2 were released from their
  tag-push runs for this, and pulseengine-layers#44 pins them. An entry whose
  asset names carry no version (wsc and with-device in pulseengine-layers)
  needs `unbound-release-reason`, which only this release's `varve-producer`
  reads; the layers gain it when they move to v0.47.0.

- A proof is now bound to the release it is ingested for, on every ingestion rung. `varve-producer` refuses an asset template (`asset` and every `asset-for` value, or the default template of the layout) that carries neither `%V` nor `%R`, and a version or release that does not name exactly one release (`latest`, `nightly`, `v4`, `3.x`), for every entry that is not an unverified opt-in; a payload `version` and its `release` tag must name the same release (a hub such as `with-device` 0.2.2 under `v0.7.2` needs the opt-out); an entry that combines `unverified-reason` with `pgp-sums` or `upstream-sums` is refused; an extension, document or crate entry is held to the same rule. The same check runs again at ingestion on each expanded asset name, after the release is verified, and an `unverified-reason` exempts nothing once a signed or listed rung vouches for the release. A layer manifest that used such a template now fails at `plan` and `deposit`. An upstream that really names its files with no version can be carried by stating why, per entry: `unbound-release-reason = "<why>"` lets the entry through at `plan` and is honoured at ingestion by mechanism: for `upstream-sums` and `unverified`, and for `cosign-sums` (its certificate identity is pinned to the release tag, provided the tag names exactly one release; a moving tag such as `nightly` is refused), but for `build-provenance` only when every statement for the asset was built from exactly the release tag (a versionless name under any other attestation is refused, because a signed proof cannot be bound to the release by name; with `pgp-sums` the pair is refused at plan time), prints a warning at plan and deposit, and is signed into the layer as part of the entry's proof annotation. The cosign rung now also requires the signing workflow's certificate identity to be `https://<host>/<owner>/<repo>/.github/workflows/<file>@refs/tags/<the release tag>` (it accepted any workflow at any ref of the repository), so an upstream that signs its release from a branch is refused until it signs from the tag (measured on the current pulseengine pins: ordeal, loom and kiln sign from `refs/heads/main`). The build-provenance rung pins no source ref (wasm-tools signs every release from `publish.yml@refs/heads/main`): the digest that vouches for an asset is the attestation subject carrying that asset's name, and the name must carry the release. Every attestation `gh` returns is read (a name given two digests is refused, a `refs/pull/*` build never vouches), and the record names the signer and ref of the statements that vouched; an attestation built from any branch is accepted when its subject names this release's asset with the matching digest. The binding is a name heuristic, plus the certificate-identity check for cosign (REQ-INGEST-001).

### Added

- A `pgp-sums` ingestion rung, between `build-provenance` and `upstream-sums`: a `[[tool]]` entry in the producer input can name a digest list, optionally its detached signature and its format (`sha256sums` or `rust-channel`), and an OpenPGP certificate to check it against with `pgp-key-file`, a path relative to the input file. The key is the operator's committed input, never fetched and never read from beside the artifact; a signature that does not verify (another key, a revoked certificate, a text signature, a digest below SHA-256) aborts the run and never falls back to `upstream-sums`, and the signer is recorded by fingerprint. The list is bound to the declared release (a `sha256sums` entry's asset names and list name must carry `%V` or `%R` and expand from a version or date that names exactly one release, never a moving tag; a Rust channel's own version must match, and a prerelease binds by its date), and entries of one release that declare different lists are refused. A revoked or encryption-only subkey, or a primary whose newest self-signatures state flags without SIGN, does not vouch, and the key that signed is recorded as its own `proof-signing-key` annotation. `varve-producer plan` refuses `pgp-sums` without `pgp-key-file`, and the environment encoding refuses the fields (REQ-SIGNEDSUMS-001).
- `varve-serve ask` now searches the text of documentation pages (Markdown, HTML and rustdoc HTML) of a verified docs payload, not only their titles and paths, and ranks a page by its best line as it does topics. A hit still prints no page text, only the question's own words a line holds; the index is built at query time, offline, and the first 512 KiB of a page is searched (REQ-AGENTDOCS-005).

- Shim passthrough, opt-in from a user-level file (REQ-PASSTHROUGH-001, varve#273). `$XDG_CONFIG_HOME/varve/config.toml` (else `~/.config/varve/config.toml`) may list `[shim] passthrough = ["tool", ...]` or `["*"]`: the shim for a tool the pinned layer does not carry then runs the executable on PATH (never a shim or varve itself) and prints one `varve: passthrough:` line on stderr naming the binary and that it ran outside the layer. A tool the layer carries is never passed through, `varve run` never is, a `varve.toml` key for it is refused, and a config file inside a repository (symlinks resolved, even when `XDG_CONFIG_HOME` points at it) or an invalid one grants nothing and the refusal says why. Without the file the refusal of REQ-SHIMFALLBACK-001 is unchanged. `varve status` lists active passthroughs (`ambient_tools` in `--json`), `varve verify` prints the allowed tools, and export stamps and signed attestation statements record them as `ambient_tools`, absent when none were allowed. Older readers ignore that field; `ExportStamp` and `AttestationStatement` now refuse unknown fields, so later readers fail closed.

### Fixed

- Shim passthrough (#351, fixing #349 against REQ-PASSTHROUGH-001 after three
  fresh-context reviews). A tool name carried anywhere in the pinned layer
  (its manifest, its `bin/`, every included or composed layer) is never
  passed through, exposed by the pin or not, compared ignoring ASCII case; if
  the carried set cannot be read, passthrough refuses; a requested or carried
  name that is not ASCII refuses (APFS folds Unicode case and normalisation
  beyond what varve can match). Two varve copies on PATH, or a wrapper script
  around a second varve, end in a `passthrough loop` error instead of a hang
  (a mark records the binary run, and a per-tool count refuses the 65th
  passthrough of one tool in one chain), while a tool that calls itself
  (recursive `make`, a git hook running `git`) still nests. Empty, relative and
  in-repository PATH entries are not searched; `.hg`, `.jj` and `.svn` mark a
  repository like `.git`. The notice escapes control, bidi, zero-width,
  separator and tag characters so it stays one line. `varve verify` says when a
  carried attestation was signed in a session that allowed ambient tools.
- A realms file can now mark the fields an older varve may skip with `ignorable = [...]` (per realm, or at top level for top-level keys). An unknown field that is not marked is still refused, so a later security field cannot be dropped silently, and a field varve knows is always enforced even if listed. The refusal now names the running varve version and says the file may come from a newer varve. This takes effect from this release on: every varve before 0.47.0 refuses `ignorable` itself, so varve's published `varve-realms.toml` does not carry it (a test keeps it out), and already-released binaries, 0.29.0 included, are not helped (#234).
- The refusal of an unknown key in a realms file no longer suggests `ignorable` where it cannot work: for a key nested inside a table such as a `retired-roots` entry it now says a nested field cannot be marked `ignorable`, and it names `ignorable` only for top-level and realm-level keys (REQ-REALM-001).
- `varve inspect` and the manifest reader now recognise the `upstream-sums` proof they write, instead of reporting it as an unknown mechanism.
- `varve-serve ask` no longer prints a documentation page's own title. A producer wrote it, so it could carry an injected instruction, and it appeared in both the human and the `--format json` output (`title`). This changes `ask` output: a docs-page hit now shows the page's path inside its payload where it showed the page's own `<title>` or `# ` heading, and the title still counts when ranking. The path is a producer's choice as well, so a path with anything but `A-Za-z0-9._/-`, or over 200 bytes, is shown as a handle `page-<12 hex>` in the title, `id` and `read` command, and `varve-serve page` opens a page by its handle. A path of safe characters can still spell words; a pointer names the file and does not vouch for it (REQ-AGENTDOCS-005).
- `varve-producer plan`: an `sdk` or `toolchain` entry that names its files through `asset-for` but sets no `asset` is still refused, but the error now says `asset-for` does not substitute for `asset` on those layouts and an `asset` template is required, instead of claiming the entry names no files (#331).

### CI and release machinery

- `tools/ci/detect-changes.sh` reads its changed paths from `GATE_PROBE_FILES` when that is set, before the event check. `.github/gate-probe.json` declares it to temper's gate probe (temper#86, report-only), which checks that a skip-able required check fails closed. The event check comes after on purpose: with no event set it runs everything, so a probe that reached it would pass without testing the classification. `tools/test_detect_changes.py` covers temper's default controls and three varve ones (a `crates/*/docs` page, a `tools/` script, an `artifacts/` file), plus a Markdown file nothing references, which must classify as not code. It is declared as `negative_controls`, the field name spar#612 uses. A report-only `gate-probe` workflow runs temper's probe action, pinned to temper main at 308848d1 (temper#87 plus a fork-routing check, `timeout` allowed and no committed bytecode), on every pull request. Restoring the old detector turns that test red.
- `pr_gates_cannot_be_switched_off` was a line scanner: it only recognised a line starting with `if:` after one `- `, so `-   if: vars.X`, a flow mapping (`- { if: ..., run: x }`) and a quoted `"if":` key all passed while GitHub honoured them. It now parses each PR workflow as YAML (new dev-dependency `yaml-rust2` in `varve-producer`; `serde_yaml` was tried and fails cargo-deny), decides PR-triggered from the parsed `on:` key, checks every `jobs.<id>.if` and `steps[*].if` against the allowlist, and also flags any `continue-on-error` that is not absent or `false` (no PR workflow uses it; the exemption list is empty).
- `tools/measure/verify-cold.sh` ignored a failed write to `/proc/sys/vm/drop_caches` (`set -e` is off inside `one_run` at its call site), so a warm run could be reported as `large-cold`. The drop is now an explicit step whose failure fails the cold run, and the pre-check attempts one real drop instead of only `sudo -n true`.
- `tools/trace-gate.py` counted `steps: [""]` and `steps: [null]` as evidence. A list now counts only if at least one entry is a non-blank string or a mapping with a non-blank value. `VER-VERIFYPAR-001`, which had no steps, now names the `measure-verify` workflow run and its `verify-cold-summary` artifact.
- `tools/measure/verify-cold.sh` and the `measure-verify` workflow (pushes to `measure/**` and manual dispatch only, GitHub-hosted, never a PR gate) measure `varve verify --timing` with a cold page cache. The first run, recorded as VER-VERIFYPAR-001, put a 2 GiB payload at read 3.655 s and hash 1.376 s cold, and read 0.180 s and hash 1.357 s warm, on a runner disk that reads cold at about 560 MiB/s (REQ-VERIFYPAR-001 clause 1).
- The install-shadow system test now also runs `install.sh`'s normal path, against a local archive served by a fake `curl`, and asserts the shadow warning in the installer's own output. Before, it ran only `check_shadow` through the check-only hook, so removing the installer's call to it left the gate green (#333).
- `pr_gates_cannot_be_switched_off` checks every `if:` in a PR workflow against an allowlist of the four conditions in use, instead of flagging only `vars.`. A switch on `github.repository`, `github.actor` or anything else a setting or fork can change is now refused (#333).
- `tools/trace-gate.py` no longer counts a `verifies` edge from a `draft` verification, or from one with no steps, as evidence for a `verified` requirement. An `inspection` or `review` record still counts without steps, since what it checked is outside this repository's CI (#333).
- `IngestProof`, its wire spellings and its `VARIANTS` list are declared once, in one macro invocation, so a new proof mechanism cannot be written without also being readable (the `upstream-sums` defect); the hand-kept variant count in the test is gone.
- Test scratch directories are per-run `tempfile::TempDir`s instead of fixed
  names in the shared temp directory that were wiped on entry, so two
  concurrent runs of one test binary (two mutation shards on one host) no
  longer delete each other's staged files and cargo-mutants cannot count the
  collision as a kill (#246).

### Independent review

Two fresh-context, refute-framed reviews cover the whole scope.

* **VER-REVIEW-V0-47-0** (#335-#341, at 6175ab9c): 1999 tests; every claim
  confirmed after the fixes in #342.
* **VER-REVIEW-V0-47-0-B** (#342-#351, at 369b2566): 2199 tests passed, 0
  failed. Confirmed: the PGP rung, passthrough, the report-only gate probe, the
  PR-gate YAML scanner, no regression. The release binding held (no older
  release's proof was accepted for a newer tag); the claim was partial only on
  wording, because `unbound-release-reason` is also honoured under
  `upstream-sums`, as documented. Seven negative controls, all red, all
  restored.
* **Passthrough** went through three further review rounds before #351; each
  found defects that were fixed test-first (see Fixed).

### Gate potency

Before tagging, the gates that changed since v0.46.0 and the gates guarding
this release's claims were audited at 369b2566. Each had a violation injected
beside a clean run, locally with CI's exact commands, not in GitHub's CI.

* **13 potent:** `pr_gates_cannot_be_switched_off`; the change detector's
  error paths; trace-gate's steps rule; the mutation-scope test; the mutation
  verdict (made-up logs and a real cargo-mutants survivor) and the aggregate
  shard gate (all 15 result and detector combinations); rivet validate; fmt,
  clippy with `-D warnings`, and test; shellcheck and the Python 3.9 floor;
  no-key-on-disk.
* **1 inert by design:** review-check, advisory at v0.x.
* **12 unproven:** MSRV, cargo deny, corrosion, coverage, SMT, the five fuzz
  targets, the system tests and the macOS leg were not controlled this time.
* **Weaker than they look (#352):** a repository variable read in a step's
  `env` can still switch a PR gate off; the change detector fails open when
  `git grep` errors; the mutation-scope test also counts a file named in a
  ci.yml comment; no-key-on-disk misses one spelling. No v0.47.0 claim rests
  on these, and none is exploited on main.

### Known limits

* **Build provenance trusts any branch build.** A workflow run on any
  non-pull-request branch of the upstream can attest a subject name and digest
  of its choosing, so push access to a branch plus write access to release
  assets is enough for that rung. `pull_request_target` and `workflow_run`
  builds report `refs/heads/<base>` and are not set aside. A branch pusher can
  also block a release by attesting a second digest for one name.
* **The release binding is a name heuristic** outside the cosign identity: a
  publisher who reuses a numbered tag defeats it.
* **OpenPGP key expiry is not checked** by the `pgp-sums` rung.
* **A passthrough record in an export stamp is unsigned** and can be stripped;
  the signed attestation is the durable record. `varve verify --all` and
  included layers do not report carried attestations.
* **A git-tracked `$HOME`** refuses the passthrough config (use
  `XDG_CONFIG_HOME`), and makes `~/bin`, `~/.local/bin` and `~/.cargo/bin`
  in-repository entries that passthrough skips.
* A test-only seam, `FIXTURE_NAMES_ARE_ARBITRARY`, skips the ingestion name
  check for about 28 older `orchestrate.rs` fixtures under `#[cfg(test)]`; it is
  absent from release builds.

### Falsification

This release is wrong if any of these is observed in the field:

* `varve-producer` deposits an asset whose cosign-signed digest list was signed
  by a workflow at any ref other than `refs/tags/<this release's tag>` of the
  upstream repository, or by another repository's workflow;
* it deposits an asset under a release whose name the asset does not carry,
  without an `unbound-release-reason` recorded in the signed manifest;
* a `pgp-sums` entry is deposited after its signature failed to verify, or is
  recorded as anything but `pgp-sums`;
* a shim runs a binary from PATH for a tool name the pinned layer or any layer
  it includes carries, or runs one without printing the `varve: passthrough:`
  line, or runs one with no user-level config allowing it;
* a passthrough chain runs indefinitely instead of ending in an error.

## v0.46.0 — 2026-11-07

*A registry credential stays with the realm it was set for, a mirror cannot
pass against less than the primary proved a moment earlier, and the producer
reads back what it writes.*

Scope chosen by the maintainer on 2026-11-06 (the lean cut): #312, #311, #305
and #306. The 15 requirements that had been planned for v0.46.0 moved to
v0.47.0.

### Upgrading: behaviour that changes

* **`VARVE_REGISTRY_AUTH` now goes only to the pinned realm's registry origin**
  (#312). Before, it was offered to the primary of every realm the process
  contacted, so a realm reached only through an `[[include]]` or a
  `support-horizon` lookup also received the credential you set for your own
  realm. Now only a source on the same origin (scheme, host, port) as the
  primary of the realm your `varve.toml` pins (or of an explicit `--from`)
  receives it; an included realm on the same registry origin still does. Any
  other realm falls back to the docker-config `auths` entry for its own host,
  or to anonymous access. If the pinned primary is a directory or OCI layout, no
  other realm gets the variable. `varve support-horizon` run outside a pinned
  project (no readable `varve.toml` naming a realm) now offers
  `VARVE_REGISTRY_AUTH` to no realm at all. If you relied on one variable authenticating
  two registries, log in to the second with `docker login`.

### Fixed

* **`varve-producer` reads back every spec it writes** (#305). The previous-spec
  reader kept `deny_unknown_fields` but did not know `docs-format`,
  `docs-entry`, `docs-title`, `docs-documents` or `libc`, so a spec carrying a
  docs payload (the pulseengine layer's varve-core-api) failed to read back. It
  now knows them all, and a test sets every field the writer can emit at once.
  A genuinely unknown field is still refused.
* **`varve-producer plan` refuses an `sdk` or `toolchain` entry with no `asset`**
  (#306) with an error naming the entry, as it already did for a
  `zephyr-module`. It panicked.
* **A later source is judged against at least what an earlier source verified
  in the same run (varve#311, REQ-MIRROR-002).** A signed line index or
  line-status that verified from the primary was only kept if the primary's
  whole attempt then succeeded. If the attempt failed over (a blob error, or a
  failed listing in `varve outdated`), a mirror was judged against the cached
  state alone, so its older but validly signed index could govern the omission
  check and be cached, `outdated` could answer "nothing newer" from it, and a
  mirror with no or an older line-status removed the first-contact floor the
  primary had just proved. Each verified document is now the baseline for every
  later source in the same operation. It is held in memory for the run and is
  not written to the cache or the high-water mark, so a refused run still leaves
  nothing behind and `varve outdated` still writes nothing.

  Two limits, so this is not read as "exactly as if cached": a status verified
  earlier in the run supplies the first-contact floor but does not count as
  local history for the first-contact rule (only a high-water mark or a cached
  status does), so it is stricter than a cached one; and a later source that
  serves no line index on a realm without `signed-index` is not bounded by the
  carried index, since the omission check is skipped and reported, as with a
  cached index.

  Trade-off: a lagging mirror that used to succeed after the primary failed over
  is now refused with `stale line-index` when the primary had already proved a
  newer index. A newer realm-signed line-status still supersedes an older one
  and states its own first-contact floor, which can be lower; that is unchanged.
  The mirror notice names a status verified in this run when it, and not the
  cache, supplied the bound.

### CI and release machinery

* **The installer-shadow gate runs `install.sh`'s own check** (#318, in #325).
  It used to grep a copy of the logic. `install.sh` gains a check-only hook,
  `VARVE_INSTALL_SHADOW_CHECK_ONLY=1`, which the gate uses and a normal
  install does not set.
* **A mutation shard that tested nothing, or caught nothing, fails** (#319, in
  #327). `tools/mutants-verdict.py` scores each shard on its summary line: no
  summary, a survivor, zero mutants tested, or none caught or timed out is red.
* **No PR gate is switched off by a repository variable** (#319, in #327). The
  selfhost-cargo systest no longer reads one, and a test fails if any PR
  workflow's `if:` reads `vars.`. The `pin` fuzz target gained seeds that reach
  its deep branch.
* **`x86_64-apple-darwin` release binaries build on `macos-latest`** (#324),
  since GitHub retired `macos-14`.
* **Dependencies:** the wasm-tools crates move to 0.263 as one set, and the
  Dependabot group now actually groups them (#326). `wsc-attestation` moves to
  0.12.0 (#323).

### Independent review

A fresh-context, refute-framed review of the whole scope ran at c210e0a3. It
ran 1977 tests and 8 probes. It is recorded as VER-REVIEW-V0-46-0, and the
#311 review on its own as VER-REVIEW-311-001.

* **Confirmed:** #312, the credential's binding at every fetch site; #306, no
  tool kind without an `asset` can reach a panic.
* **Partial:**
  * #305: removing the tool-level `deny_unknown_fields` left every test green,
    and so did a writer field added as `None` everywhere.
  * #311: "exactly as if it had been cached" overstated the change.
  * Traceability: REQ-MIRROR-002 still said a source "can only raise" the floor,
    and no requirement clause stated #311's carry, #312's binding or #306's
    refusal.
* **Fixed test-first before promotion** (#332): the `varve docs environment`
  credential paragraph; a tool-level unknown-key test; a drift test that fails
  to compile when a writer field is added without the reader; the mirror
  notice's wording; the CHANGELOG limits; REQ-MIRROR-002 D2, D6 and D7, and
  REQ-SDKDEPOSIT-001 clause 6.
* **Filed, not fixed:** #331, a toolchain named only through `asset-for` is
  refused with a misleading message. It panicked before, and it fails closed.

### Gate potency

Before tagging, the gates that changed since v0.45.0's full audit, the three
it left unproven, and the gates guarding this release's claims were audited
on main 137f2042. Each had a violation injected and a clean run beside it.
These controls ran locally with CI's exact commands, not in GitHub's CI.

* **6 potent:** install-shadow; the mutation verdict and its aggregate gate (a
  skipped or cancelled shard cannot make it green); the required-context
  switches, with the change detector failing closed on every error path tried;
  shellcheck and the Python 3.9 floor; `rivet validate` and trace-gate; fmt,
  clippy with `-D warnings`, and test.
* **Coverage** goes red only on a failed test, install or artifact round trip.
  It has no threshold, by design.
* **0 inert.**
* **Weaker than they look (#333):** the install-shadow gate proves the check
  works, not that the installer calls it; the switch scanner flags only
  `vars.`; trace-gate counts a draft verification with no steps as evidence.
  The requirements behind the first two are `implemented`, not `verified`.

### Known limits

* A layer manifest's counter is not carried between sources the way the line
  index and line-status are.
* Each `[[include]]` is fetched with its own high-water marks, so nothing an
  earlier include proved bounds a later one.
* With a directory `--from`, an include of the pinned realm itself gets no
  `VARVE_REGISTRY_AUTH` (it fails closed).

### Falsification

This release is wrong if any of these is observed in the field:

* `VARVE_REGISTRY_AUTH` sent to a source whose origin (scheme, host, port)
  differs from the pinned realm's primary or an explicit `--from`, or sent to
  any other realm when the pinned primary is a directory or OCI layout;
* in one run, a mirror's line index older than one the primary had already
  verified governing the omission check, being cached, or letting
  `varve outdated` answer "nothing newer";
* in one run, a mirror installing below a first-contact floor stated by a
  status the primary had already verified;
* anything carried between sources found on disk after a run, in the cache or
  the high-water mark;
* `varve-producer` failing to read back a spec it wrote, or `varve-producer
  plan` panicking on any manifest.

## v0.45.0 — 2026-11-06

*A realm's mirrors are used without ever becoming an authority, a realm can split
its signing key by role, and a harvest that could not finish says so instead of
being cached as "no help".*

Scope chosen by the maintainer on 2026-11-04 (the lean cut): REQ-AGENTDOCS-006,
REQ-MIRROR-002 and REQ-KEYROLES-001, with REQ-SIGNERSEAM-001 as its first step.
The other 15 planned requirements moved to v0.46.0.

### Upgrading: behaviour that changes

* **Declared `mirrors` are now used** (#301). Before, they were parsed and never
  read. What a mirror may and may not do:
  - A mirror is tried only when the primary fails with inauthentic or
    unavailable bytes. A verified refusal from the primary, such as rollback,
    below floor, a channel demotion or platform, is final.
  - **First contact with a line needs the primary.** A machine with no
    high-water mark and no cached status for the line is refused
    (`FirstContactNeedsPrimary`) before any mirror is contacted.
  - Rollback consent and the support-horizon baseline come from the primary only.
  - Credentials go only to the origin they belong to, and never to a cleartext
    mirror.
* **A broken `varve.toml` is an error.** Before, a pin file that existed but
  failed to load fell back to `VARVE_TRUST_ROOT`.
* **`varve-serve context`** prints `harvest incomplete: <why>` for a tool whose
  `--help` or docs could not be harvested (spawn failure, timeout), and never
  caches that result (#307). Harvest caches written by v0.44.0 are discarded
  once and harvested again, because v0.44.0 cached failed harvests as "no help".

### New

* **Key roles (REQ-KEYROLES-001, DD-041).** A realm may declare
  `key-roles = true` and a `delegation-file`. The root then signs only the
  delegation. LAYER keys sign layer manifests, attestations and release sums,
  and STATUS keys sign line-status and line-index. Every consumer verifies each
  document under its role. A missing or refused delegation is an error, never a
  fallback to the root. Realms without the keys are unchanged.
  - Producer: `varve sign-delegation`, plus `--delegation` on every signing
    command.
  - A roles realm publishes no baseline line-status.
  - `VARVE_TRUST_ROOT` with no pin is root-only, so use a roles realm through a
    pin.
* **Signer seam (REQ-SIGNERSEAM-001).** Every signature goes through
  `RealmSigner`, and the bytes signed are identical to before.

### Independent review

A fresh-context, refute-framed review of the whole scope is recorded as
VER-REVIEW-V0-45-0 (advisory at v0.x, REQ-INDEP-001).

* REQ-KEYROLES-001 and REQ-SIGNERSEAM-001 are CONFIRMED. The reviewer
  recomputed the five golden signatures independently.
* REQ-MIRROR-002 and REQ-AGENTDOCS-006 were PARTIAL, one clause each:
  - the fetch-site scan did not see primary-only accessors;
  - v0.44.0's poisoned harvest caches survived an upgrade.
* Both were reproduced and fixed test-first before promotion, along with one
  message that had a run of spaces.

### Gate potency

Before tagging, each of the 22 required checks on main a89dba6a was audited by
injecting a violation and watching for red:

* **18 potent.**
* **3 unproven:** the end-to-end systests, the shellcheck half of Script
  portability, and coverage.
* **1 inert:** the installer-shadow gate (#318). It greps `install.sh` rather
  than running it. REQ-INSTALLSHADOW-001 is `implemented`, not `verified`, so no
  verified claim rests on it.
* **Weaker findings (#319):** a vacuous mutation shard would pass; the `pin`
  fuzz target's deep branch is unreached; one required systest can be skipped by
  removing a repo variable.

### Known limits

* The delegation's counter is not yet enforced against rollback.
* With the primary down, a machine that has installed before can be served a
  mirror state no older than what it recorded. A fresh machine cannot install
  from a mirror at all.

### Follow-ups filed

#311 (carry the newest verified counter across sources) and #312
(`VARVE_REGISTRY_AUTH` offered to included realms' primaries, which predates
this release).

### Downstream

pulseengine-layers' `deposit-layer.yml` needs changes before any realm turns on
key roles: drop the baseline-status step and pass `--delegation`. Realms without
roles need nothing.

### Falsification

This release is wrong if any of these is observed in the field:

* a machine with no high-water mark and no cached status for a line installing
  bytes it got from a mirror;
* a mirror overturning a verified refusal from the primary (rollback, below
  floor, a channel demotion or platform);
* a credential sent to an origin other than its own, or to a cleartext mirror;
* in a realm declaring `key-roles = true`, any document accepted under a key
  outside its role (a root-signed layer manifest, status or index; a
  LAYER-signed status; a STATUS-signed layer), or a missing or refused
  delegation falling back to the root;
* in a realm without key roles, a signature differing by a byte from what
  v0.44.0 produced for the same input;
* `varve-serve context` reporting a harvest that timed out or could not spawn as
  "no help", or serving it from cache.

The release binaries were published by a re-dispatch of `release.yml` from main
on 2026-11-06, after the first tag-push run was cancelled when GitHub retired
`macos-14` (#324). The signing certificate therefore names
`release.yml@refs/heads/main`, not `@refs/tags/v0.45.0`. The documented
verification identity accepts both.

## v0.44.0 — 2026-11-04

*A digest in your pin is consent to install below the machine's anti-rollback
mark, an agent learns what a pin holds without running every tool, and exports
are checked for what they hold.*

Scope, trimmed by the maintainer on 2026-10-29 to what is built: REQ-ROLLBACK-002,
REQ-SHIMFALLBACK-001, REQ-EXPORTCONTENT-001, REQ-AGENTDOCS-001, REQ-AGENTDOCS-002,
REQ-SERVELAYER-001, REQ-ADVISORYWATCH-002 and REQ-COMPOSEWINDOW-002, plus
REQ-ZMODEXPORT-001 (clauses 1, 2 and 5 and the `build: depends` closure), added
on 2026-11-03. Work that was planned and not built moved to v0.45.0 (see "Moved to
v0.45.0").

### Upgrading: behaviour that changes

* **`varve verify --export` re-hashes the exported tree** (#288). A file changed,
  removed or added after export now fails, naming the first such path. A stamp
  written by an earlier varve has no content digest and is reported
  UNVERIFIABLE. Re-run the export once to fix it.
* **A shim for a tool the pin does not carry still refuses**, and now lists what
  you can do instead: the binary on PATH, with a command that runs it directly,
  and installed layers that carry the tool, with the pin line that selects them
  (#273).
* **`support-horizon --manifest` refuses an include that was out of support
  before the composition's issue date**, even with `--past-includes` (#285). The
  cap also holds through includes of includes.
* **The advisory watch reports more, and says how sure it is.**
  - A crate payload is checked against RustSec by its own name.
  - Every SBOM component is checked or reported unchecked, with its reason.
  - An advisory that names a sibling crate of the payload's repository is a
    *qualified* finding (`detection: "qualified: …"`), not silence. That
    restores wasmtime's GHSA-m9f7-9w4p-gv38.

### New

* **Digest consent (REQ-ROLLBACK-002, #256).** A layer the project pins by digest
  installs below this machine's anti-rollback mark when the line's newest signed
  line-status reports it supported and not yanked, and the install says so.
  These still refuse: a pin by name; a yanked layer; one past its support
  window; one below the line's floor; one with no verifiable status. The mark
  never lowers. A registry replaying an older status cannot undo a yank.
* **`varve-serve context` and `varve-serve ask` (REQ-AGENTDOCS-001/002).**
  - `context` prints an orientation: every tool's own help line, subcommands and
    caveats, the held payloads with the command that gets each out, and names a
    tool points to that the pin does not carry.
  - `ask "<words>"` returns pointers into the verified docs, each with the exact
    command that opens it. Commands are quoted so a layer cannot inject into
    them, and no docs text is printed.
  - Measured against fresh agents in `evals/agent-context/`: 2–4 fewer tool calls
    a session, the same correctness, and the only setup that reliably finds the
    exact page for a named type.
* **`varve-serve --layer` is honoured everywhere (REQ-SERVELAYER-001, #286)**, and
  every command it prints carries the same `--layer`.
* **Zephyr modules without Python or a west.yml edit (REQ-ZMODEXPORT-001).**
  - A `zephyr-module` payload must carry `zephyr/module.yml`, or the deposit
    refuses it.
  - `varve export-zephyr-modules --out D` writes each module and
    `D/zephyr-extra-modules.cmake`, used as
    `west build ... -- -C D/zephyr-extra-modules.cmake` or in a plain cmake build.
  - A module whose `build: depends` names a module the export does not carry is
    refused.
  - A module that declares `package-managers: pip` is refused unless the layer
    records an opt-in for it, and that opt-in is checked again at export.
  - Not yet: the check for a name clash with the workspace's own modules, and
    the offline gale build. Both are REQ-ZMODEXPORT-002, in v0.45.0.

### Security

* **Zephyr export review findings, fixed before release.**
  - `module.yml` refuses every YAML tag. A `!!merge` tag let PyYAML see a pip
    requirement that varve's parser did not.
  - Re-export replaces only directories varve marked as its own, and never
    writes through a symlink.
  - Duplicate module names that differ only in case are refused.
* **Review findings (v0.44.0 clean-room review).**
  - Printed commands now quote every layer-supplied word.
  - A qualified advisory becomes certain when an exact match arrives under an
    alias.
  - The composition walk compares dates as dates and is bounded.

### Moved to v0.45.0

REQ-KEYROLES-001, REQ-DOCSINLAYER-001, REQ-BUILTINDOCS-001, REQ-EVIDENCE-001,
REQ-VERIFYPAR-001, and the split-off clauses REQ-AGENTDOCS-004/005,
REQ-COMPOSEWINDOW-003 and REQ-ADVISORYWATCH-003. Also
REQ-MIRROR-002: realm mirrors are parsed and never used (#301). REQ-MIRROR-001 is
demoted from verified to implemented until that lands.

### Known

* varve's own `varve.toml` pins 2026.09.12 by name. On a machine that has seen a
  newer 2026.09 layer it is refused as a rollback; pinning it by digest fixes
  that with this release.

## v0.43.0 — 2026-10-22

*An advisory arrives as a prepared line-status, a composition's support is capped
by what it composes, and two independent reviews found what this release fixes.*

`rivet release status v0.43.0`: REQ-ENVQUOTE-001, REQ-NOPINNOTOOL-001,
REQ-SBOMFIELDS-001 and REQ-MUTANTDEBT-001 are **verified**.
REQ-ADVISORYWATCH-001 and REQ-COMPOSEWINDOW-001 ship **implemented**, not
verified, by the maintainer's decision: each has a clause that can only be shown
after this release, with the open work moved to v0.44.0 (see "Not verified in
this release").

### Upgrading: behaviour that changes

* **A pin with no realm needs its trust root every time a tool runs.** `which`,
  `run`, the shims and `shim install` now refuse when `VARVE_TRUST_ROOT` is unset,
  with the reason `status` always gave. And it must be the root that SIGNED the
  layer: dispatch checks the layer's retained signature, so another key refuses
  as `varve verify` does. A realm pin is unaffected; it carries its root in
  `varve-realms.toml`.
* **The SBOM author is named by the signing root's key fingerprint**, not by the
  realm name in your `varve-realms.toml`. A realm name is a local label, so the
  same signed layer used to produce different SBOM bytes in different projects.
* **`varve.toml` refuses an `[[export]] out` containing a control character.**

### Security

* **`varve env` could be made to run a command by a cloned repository.** An
  `[[export]] out = "sdk\ntouch PWNED\n#"` ended the comment `varve env` prints
  for the export and put the rest on a line of its own, which
  `eval "$(varve env)"` ran. The store root and script path are quoted
  literally too (#46): `$`, backticks and quotes in `$VARVE_ROOT` or the project
  path stay text. The round trip is shown by running the output in sh, bash,
  zsh, dash and, in CI, fish.
* **`varve shim install` printed an injectable line for your login config**
  (`. "<root>/env"`, where `$(...)` stays live). It is quoted literally now.
* **A realmless pin dispatched tools no root in scope vouched for**, with the
  trust root unset or pointing at an unrelated key, while `status` and `verify`
  refused. See "Upgrading".
* rustls-webpki 0.103.16 and webpki-roots 1.0.10, for RUSTSEC-2026-0381 and
  RUSTSEC-2026-0382 (distrusted emSign intermediates).
* `ureq` is capped below 3.5: ureq 3.5.0 broke `wsc` 0.11.0, so a build
  without varve's lockfile (`cargo install varve` without `--locked`) failed to
  compile (pulseengine/sigil#319).

### The deposit refuses a malformed tool entry

Two `TARBALL_TOOLS` entries fused by a missing space used to parse as one
plausible tool and silently drop the other (#267). One validator now decides an
entry's shape, used by the deposit before it fetches anything and by its system
test; a negative control fuses two real entries and requires both to refuse.

### An advisory arrives as a prepared line-status

`varve-producer advisories` reads every layer on every supported line from the
signed line index and each layer's signed manifest. It checks each tool against
its repository's GitHub security advisories by version range, and each library
inside a tool against RustSec through the upstream SBOM: the one the deposit
recorded, else the release's own, used only when the release's verified sums
cover it. It writes the next `line-status/<line>.json` and never publishes.

What it cannot check is reported with a reason, never dropped, and "nothing new"
never stands over an unchecked payload. A source it cannot read fails the run.

### A composition never promises support past what it composes

`varve support-horizon --manifest layer.toml` caps a composing layer's support
window at the earliest window among its includes. Each window is read from the
include's own signed line-status and verified against that include's realm
root. An include with no line-status, or one that states no window, refuses the
horizon. Exceeding the cap takes `--past-includes "<reason>"`.

### The layer SBOM carries supplier, author, license and dependencies

Each component names its supplier from the signed upstream repository, with the
signed proof signer recorded beside it (and flagged when it names a different
organisation, as a reusable signing workflow does). The deposit records the
upstream's declared license and SBOM through its proof. Re-emitting the same
signed manifest is byte-identical anywhere.

### No pin, no tool; a shim failure says it was one

With no `varve.toml` in scope, `which`, `run` and the shims refuse exactly as
`status` does, instead of resolving something from the old top-level store.
`varve list` names that store, says which root can vouch for it, and leaves it
on disk. A failure while varve runs as a shim now says it was invoked as one and
under which name.

### Declared mutation debt is measured in full

The nightly mutation run shards the `[not-yet]` files of `mutation-scope.toml`
(read at run time, never copied into the workflow) into jobs that finish inside
the cap. A shard with no summary, or one that tested a different number of
mutants than planned, is INCOMPLETE and turns the run red; it is never a zero.
The first scheduled run on main (run 39736152885) completed all four shards
inside the cap, each testing exactly its planned count: 945 mutants across 21
files, 111 surviving. That is the debt that was declared, now counted.

### Not verified in this release

* **REQ-ADVISORYWATCH-001.** No layers repository runs the watcher on a schedule
  yet; that needs this release. Crates are not checked against RustSec by name,
  and some SBOM components are reported rather than checked. Moved to
  REQ-ADVISORYWATCH-002.
* **REQ-COMPOSEWINDOW-001.** The cap holds for direct includes only. An expired
  include is not refused, the override reason is not signed, and no layers
  repository passes `--manifest` yet. Moved to REQ-COMPOSEWINDOW-002.
* **#277:** a binary changed in the store after install still runs, for every
  pin, until `varve verify` is run. It is a design question, not a regression.

### Falsification

This release is wrong if any of these is observed in the field:

* any `varve.toml` field, `VARVE_ROOT` or project path that makes
  `eval "$(varve env)"`, or the line `shim install` prints, run a command;
* a realmless pin dispatching a tool with no trust root, or with a root that did
  not sign the layer;
* two SBOMs of one signed manifest differing by a byte;
* a composing layer's `support-horizon --manifest` later than any direct
  include's signed window, without `--past-includes`;
* the advisory watch writing a line-status that omits an advisory it could
  read, or reporting "nothing new" while something went unchecked;
* a nightly mutation report reading MEASURED for a shard that did not test its
  planned mutants.

## v0.42.0 — 2026-10-15

*A moved pin arrives prepared: the scanner derives the version, re-measures the
proof, and writes the change for a person to approve.*

`rivet release status v0.42.0` — 4 artifacts, 3 verified, 1 accepted, cuttable.

### Every "needs a person" case was mechanically derivable

Until now `varve-producer scan` reported what had moved and stopped: a payload
whose version the tag did not spell, or an `unverified` opt-in whose reason
named the old release, came back as work for someone to do by hand
(REQ-AUTOBUMP-001, REQ-PREPARED-001, #251).

* **The version is derived.** From the tag where the tag implies it
  (`v1.262.0` → `1.262.0`, a digit-free prefix rule), otherwise from the asset
  names the new release actually publishes, solved against the entry's asset
  template. A disagreement between assets, an empty solution or a `/` in it is
  refused, never guessed.
* **An opt-in is re-measured.** A moved `unverified` payload is probed through
  the same ingestion ladder a deposit trusts (`GhSource::probe`), once per
  release. If proof now exists the opt-in is dropped; if not, the measurement
  is restated for the new release.
* **`scan --apply` writes it.** The proposal is applied to `layer.toml` with
  `toml_edit`, so every comment and the operator's `accepted`/`exit` prose
  survive byte for byte, and the result is re-parsed by varve's own validator
  before it is returned — a manifest varve would refuse is never written.
  Where `version` is also the release tag (no `release` field), the tag's
  spelling is kept.

Measured against wasm-layers' real manifest: wasm-tools `v1.260.0 → v1.262.0`,
wac `v0.11.0 → v0.12.0` with its opt-in re-measured, wasmtime `49.0.1 → 49.0.2`
with `release = "v49.0.2"`; every tag exists upstream and `plan` accepts the
result.

### An opt-in reason is split into what was measured, accepted and would end it

```toml
[tool.unverified]
measured = "bytecodealliance/wac v0.12.0 publishes no sums and no provenance."
accepted = "..."
exit     = "..."
```

Only `measured` is restated by the scanner; the operator's judgement is never
edited by heuristic. The one-string `unverified-reason` still parses; giving
both forms is refused. A split-form opt-in is an opt-in everywhere it is read
(#259 found one reader that missed it).

**wasm-layers needs this release:** its `layer.toml` already uses
`[tool.unverified]`, which v0.41.0 rejects (`unknown field 'unverified'`).

### Security

rustls 0.23.46, for RUSTSEC-2026-0346, -0347, -0348 and -0349 (lockfile only).

### Falsification

This release is wrong if any of these is observed in the field:

* a scan proposing a version the release does not publish, or a tag spelling
  upstream does not have;
* `scan --apply` writing a manifest `varve-producer plan` refuses, or changing
  any byte of an entry it did not report as moved;
* an opt-in carried forward to a new release without being re-measured, or two
  tools of one release given different measurements;
* an `accepted` or `exit` text altered by the scanner.

### Not in this release

Composition support windows (#254), `varve env` quoting (#46), the SBOM's
supplier/author/license/dependency fields, and the shim and no-pin messages are
in review for v0.43.0.

## v0.41.0 — 2026-10-08

*An upstream that proves each file separately is proven, a tool is carried only
where it can run, and a layer carries WIT packages flat.*

`rivet release status v0.41.0` — 7 artifacts, 6 verified, 1 accepted, cuttable.

### varve refused bytes upstream fully attests

`pulseengine-wasm` could not deposit, and the reason was ours. GitHub's
`attest-build-provenance` produces two shapes and nothing announces which is
in use:

| upstream | attestations | subjects each |
|---|---|---|
| `bytecodealliance/wasm-tools` v1.260.0 | one, batched | 10 |
| `bytecodealliance/wasmtime` v49.0.1 | one per asset | 1 |

varve probed a single asset, cached that statement, and treated its subject
list as the release's complete set of covered digests — an assumption the code
stated out loud and which is false for the second shape. Every asset the
probed statement did not name was refused:

```
Error: bytecodealliance/wasmtime: wasmtime-v49.0.1-aarch64-macos.tar.xz
is not named by the build-provenance proof.
```

`gh attestation verify` exits 0 for that exact file and exits 1 on a one-byte
flip of it, so the disagreement was varve's. **Fail-closed** — it refused
proven bytes rather than accepting unproven ones, so there was never a hole;
it was a liveness defect that stopped a realm depositing. Not a v0.40.0
regression either: v0.38.0, the pin that realm actually ran, failed
identically (#245).

Each planned asset the probed statement does not name is now verified against
its own bytes and its own statement, and the results are merged under the
existing conflict rule — one name at two digests is still a refusal. A batched
statement still answers for every asset it names, at **one** verification per
release, because that cost is part of the contract and a "verify everything
always" fix would have been correct and silently ten times more expensive
(REQ-PROVSHAPE-001, DD-037).

Measured against the real upstream with `varve-producer deposit`, which stages
without publishing: zero provenance refusals, and wasmtime v49.0.1 ingested
for **all four** platforms where before at most the probed one could pass.

### A tool can be carried for fewer platforms than the layer

A layer declared its platforms once and every tool was planned for all of them;
a platform was dropped only when the release did not publish the asset. That
covers "upstream does not build this". It does not cover "upstream builds it and
varve cannot carry it", which is a different fact and now has its own field:

```toml
[[tool]]
name      = "wasm-opt"
repo      = "WebAssembly/binaryen"
version   = "133"
release   = "version_133"
platforms = ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"]
```

The measured case is `WebAssembly/binaryen` 133. Its Linux binaries are
statically linked and stand alone — `wasm-opt` is 18.7 MB and references no
`libbinaryen` at all. Its macOS binaries are 1.7 MB stubs that load a 15 MB
`@rpath/libbinaryen.dylib` from `@loader_path/../lib`. A varve `tool` payload is
one executable with no sibling directory, so a macOS payload would be fetched,
verified, signed into the layer, installed, verified again — **every check
passing** — and then fail at the first exec.

Expressing that by pointing `asset-for` at a macOS filename that does not exist
was rejected: binaryen *does* publish macOS assets, so the manifest would assert
something false, a 404 would be enacting a policy, and the real reason would be
recorded nowhere.

Absent the field, a tool is still carried for every platform the layer declares.
A platform the layer does **not** declare is a refusal naming the tool, the
platform and what is declared — never ignored, because an ignored entry reads
exactly like a typo and its symptom is a tool quietly missing from a signed
layer, which is how layer 2026.09.18 shipped without a single Linux build of
five tools. The field narrows; it can never widen.

`assembler_env` refuses to translate it into the legacy env encoding, beside the
existing `sdk` and `upstream-sums` refusals. Dropping it there renames nothing —
it assembles the tool for the platform the realm excluded (REQ-TOOLPLAT-001,
DD-038).

A manifest using `platforms` needs varve ≥ 0.41.0; older versions reject the
unknown field rather than ignoring it.

This does not change the payload model. A tool needing a runtime library beside
it still cannot be carried on any platform — that capability, or an `sdk`
payload reached by path rather than by shim, is what binaryen on macOS would
need.

### A layer carries WIT packages flat

`kind = "wit"` had existed as a name since REQ-KIND-001 — it parsed, sorted and
appeared in `inspect`, and nothing consumed it. A `wit` payload is now exactly
one WIT package at its own digest, stored flat, so one `wasi:io@0.2.0` in a
layer is one set of bytes rather than several vendored copies nobody compares.
The dependency closure is computed from the signed packages themselves, never
restated in `layer.toml`, and `varve export-wit` materialises a tree offline
from the verified store. A closure that cannot be completed is a refusal naming
the missing package, not a partial tree that fails later inside somebody else's
tool (REQ-WIT-001, DD-036).

### Falsification

This release is wrong if any of these is observed in the field:

* a payload recorded as `build-provenance` whose digest is not named by a
  verified statement about that asset;
* an asset nothing attests being ingested because a sibling of it was;
* a release with one batched attestation costing more than one
  `gh attestation verify`;
* `varve export-wit` writing a tree that omits a package the root imports, or
  writing anything at all when the closure cannot be completed.
* a tool declaring `platforms` being planned for a platform outside that list,
  or a tool declaring none being planned for fewer than the layer declares;
* a layer.toml carrying a `platforms` restriction translating into the env
  encoding without a refusal.

### Not in this release

`signed-index = true` is still **not** declared for the pulseengine realm. The
flag is realm-wide and line 2026.09 has 19 layers with no index, so declaring
it would fail closed on every pin against that line.

The `pulseengine-wasm` deposit is still blocked, now on a realm manifest
defect rather than on varve: wasm-layers' `binaryen` entry names no `binary`,
so the assembler looks for a file called `binaryen` in an archive that ships
`wasm-opt`, `wasm-as` and friends. Which of binaryen's executables that realm
should carry is a content decision, tracked separately.

## v0.40.0 — 2026-10-06

*The layer says what it carries, and a consumer can ask what is newer without
installing it.*

`rivet release status v0.40.0` — 4 artifacts, 4 verified, cuttable.

The theme of #202 was "the layer tells the truth". Two of its claims turned out
to be false in the published artifact rather than merely missing, and both are
measurements this release makes instead of implications it leaves.

| | before | now |
|---|---|---|
| a musl payload under a gnu platform key | the signed manifest said `gnu`, the filename said `musl` | `eu.pulseengine.platform.libc`, measured from the ELF |
| "is there a newer layer?" | only answerable by running an install you did not want | `varve outdated`, from the realm's signed index |
| the realm's signed line index | read since 2026-09-06, **never published by anyone** | published, and acted on |
| "what would changing to it change?" | two `varve inspect` runs and your own eyes | `varve diff`, from the signed manifests |
| a WIT package and its dependencies | nothing materialised them | `varve export-wit`, in the layout `wkg` reads |
| an `unverified-reason` after a version bump | travelled unchanged into the next signed layer | refused unless it names the release it measures |

### The manifest was asserting gnu over bytes that need nothing

Layer 2026.10.1 filed `ordeal` under `eu.pulseengine.platform =
aarch64-unknown-linux-gnu` from an asset named
`ordeal-v0.24.0-aarch64-unknown-linux-musl.tar.gz`. Ten of its 25 Linux
payloads were musl-sourced and no annotation anywhere recorded a libc, so the
only way to tell was to read the asset *filename* — the inference varve refuses
in every other place it decides what a payload is. Here the signed annotation
was the misleading one, which is worse than silence: #175 measured a GLIBC_2.39
floor, and a reader of the manifest would conclude it applied to payloads that
in fact have none.

The floor is now measured from `PT_INTERP` in the payload's own ELF, at the
point the producer already reads those bytes for the architecture check, and
signed into the manifest beside the platform. A payload nothing could measure —
a Mach-O, a script, a tree — records **nothing**, not `static`: absence of
evidence is not a portability guarantee.

### A check that could not fire, for twenty-five days

`REQ-INDEXAUTH-001` shipped on 2026-09-06 complete, tested and verified, and
its own notes named the gap: *a fetch path with no publisher is a check that
cannot fire*. No realm had ever published a line index, so omission detection
and every guarantee resting on it were reasoning about a document nobody had
written.

`varve outdated` answers whether the line holds a layer newer than the pin,
from the **signed** index and nothing else — a registry's tag listing is
refused, because a host that hides a layer serves nothing that fails
verification, so a listing cannot tell *"there is nothing newer"* from *"I am
not telling you"*. Where no index is published it says so, and `--json` carries
an `answerable` flag so a pipeline can tell the two apart. It writes nothing:
not the pin, not the store, not the rollback mark.

`tools/systest/line-index.sh` publishes one into a real registry and acts on
it, with four controls — no index, a realm that promised one and has none, an
index signed by another key, and an index naming a layer the registry will not
serve. The pulseengine realm published its first index the same day.

### `varve diff`, which landed after the v0.39.0 tag

It diffs two layers by their SIGNED manifests — added, removed, changed in
version — offline, for two layers already installed, and says what it cannot
know when one side is absent rather than silently fetching it. `--format json`
is the only producer of delta data (DD-032); the table renders that JSON.

The ingestion proof travels as a **finding**, not a column: `synth LOST its
proof of origin: cosign-sums -> unverified` is the single most important thing
a bump can tell an operator, and it is invisible in a version comparison.

Honest about its reach: attribution in a composition is by **realm**, not by
layer id, so two included layers sharing a realm are not distinguished; and the
renderer in `crates/varve/src/diff.rs` is declared `[bin-target]`, so it carries
no mutation coverage of its own.

### Breaking, for realm authors only

A `layer.toml` whose `unverified-reason` does not name the release it justifies
is now **refused at parse**. A reason for carrying unverified bytes is a
measurement of one release and does not carry forward: a scanner that bumps
`version` has no idea the prose beside it just became false, and the stale
excuse would travel into the signed layer where every consumer reads it as
current.

All three PulseEngine realms already comply and none is affected. A third-party
realm whose opt-in text omits its own version will need one line changed.

### Falsification

This release is wrong if any of these is observed in the field:

* a Linux payload carrying `eu.pulseengine.platform.libc = static` whose binary
  has a `PT_INTERP` segment, or one carrying `glibc` that runs on
  `distroless-static`;
* `varve outdated` reporting `answerable: true` against a realm that publishes
  no signed index, or reporting a layer the realm's index does not name;
* `varve outdated` changing a pin, a store or a high-water mark;
* a deposit whose `unverified-reason` names the pinned release being refused.

### Not in this release

`signed-index = true` is **not** declared for the pulseengine realm. Line
2026.09 has 19 layers and no index, so declaring it would fail closed on every
pin against that line — including covalent's `[[include]]`. The index is a
floor; 2026.10 is covered and 2026.09 is not claimed.

## v0.39.0 — 2026-09-29

*Linux binaries that start where our consumers run, a layer that is only a
composition, and varve pinning its own toolchain at last.*

`rivet release status v0.39.0` — 1 artifact, 1 verified, cuttable.

Cut on the v0.37.0 precedent: a consumer is blocked. The `covalent` realm — the
worked multi-realm example — cannot deposit its first layer until a RELEASE
carries the composition-only install fix, because its deposit workflow runs a
released varve. `REQ-KEYROLES-001`, `REQ-VERIFYPAR-001` and
`REQ-LAYERDIFF-001` move to v0.40.0 with the reason recorded on each.

| | before | now |
|---|---|---|
| Linux payloads | glibc only, a 2.39 floor nobody chose | musl archives beside the gnu ones |
| a layer that is only a composition | refused at install — "carries no entry for platform" | installs; its includes land beside it |
| an included realm's partition | nested INSIDE the composing realm's | a sibling, where the walk looks |
| rivet's version | declared in four places that disagreed | one pin, read by both workflows |
| `pulseengine-wasm` | published a layer nobody could resolve | in the realms file consumers download |

### The libc floor was the runner image's, not a decision

Measured by reading the ELF of every binary this organisation ships: all Linux
payloads are dynamically linked, six of ten with a **GLIBC_2.39** floor. That
excludes Ubuntu 22.04, Debian 12, RHEL 9, Amazon Linux 2023, Alpine and
`distroless-static` — the air-gapped and regulated ground varve is built for. A
layer's portability is the *maximum* floor across its payloads, so one payload
sets it for the whole toolchain: a consumer on RHEL 9 installs cleanly,
verifies cleanly, and cannot execute a single tool.

varve now publishes statically linked musl archives beside the gnu ones
(`REQ-LIBCFLOOR-001`). A constraint found while implementing it, and worth
knowing before anyone copies the pattern: **musl cannot be a new platform.**
`host_platform()` resolves every Linux host to `{arch}-unknown-linux-gnu`, so a
musl-*keyed* payload would match no host and fail closed. The triple in a layer
is a platform **key**, not a libc claim — a musl asset fills the gnu-keyed slot
through `asset-for`, exactly as the `pulseengine-wasm` realm already does for
`wac`.

`install.sh` keeps selecting gnu until a musl build has been produced and run.
Switching a bootstrap default to an artifact that has never existed is not a
default, it is a guess. `release_targets.rs` holds both ends: every triple the
installer can select must be built, and every target the release publishes must
appear in the message an unsupported host reads.

### A layer that carries only a composition is not an empty layer

Building the `covalent` realm — one pin over the PulseEngine toolchain and the
bytecodealliance component tools — it deposited, signed, and then would not
install:

```
layer 2026.09.0 carries no entry for platform x86_64-unknown-linux-gnu —
refusing to install a wrong-architecture toolchain
```

The fail-closed platform rule is right and stays. It asked the wrong question.
A composition edge is not a payload — it names another layer's manifest and the
fetch loop deliberately skips it — so a pure composition has **zero** entries
that could ever match a platform, and "none matched" is not evidence of a wrong
architecture. `deposit` learned this at v0.37.0; `install` had not.

The second half was ours: `fetch_included_layer` derived an included realm's
partition from the *composing* realm's root instead of the store root, so
transitive installs nested realms inside each other. Install reported success
and the next command could not find the layers.

Both now proven end to end — one pin, three realms, 66 payloads, each layer
verified against its own root.

**If you are on v0.38.0, you can drop the workaround.** The nesting was live in
the last release, and consumers verifying a composed layer were told to promote
the transitively-fetched realms up to `$VARVE_ROOT` by hand before running
`varve verify`. That is no longer needed: the includes land as siblings, which
is where the walk has always looked. Nothing has to be moved, and an existing
store that was promoted by hand is already in the right shape.

The fix was one variable at one call site, and reverting it left all 108 CLI
tests green — reaching that line needs a live registry for a second realm, so
nothing in the suite could see it. It is now held by a source-level gate
instead: every `effective_root` argument in shipped code must *name* a base
root, because `store.root()` does not tell a reviewer whether that store is the
base or already a partition, and that ambiguity is where the bug lived.

### varve pins its own toolchain

rivet was declared in four places that disagreed: twice in these workflows
(v0.32.0), once in the layer varve itself publishes (v0.38.0), once on whoever's
PATH. It bit this project during v0.38.0's release — a `rivet release notes`
step worked on a laptop and silently did nothing in CI, because CI's rivet
predated the subcommand. The release shipped with a warning in the log and a
note nobody wrote.

`varve.toml` now names the layer, both workflows resolve rivet through it, and
`RIVET_VERSION` is gone. CI builds the varve under test and uses **that** to
install the pin, which makes this the only place varve dogfoods `install`
against a real published layer on every pull request.

What the pin does **not** cover, said in the file rather than left to be
inferred: the `varve` binary under test. That must be the build from the
working tree, or the gate proves nothing.

### Also

- `pulseengine-wasm` is in the `varve-realms.toml` consumers download. It had a
  published layer, a root and a registry, and nothing distributed its
  definition — so nobody could resolve it, and a composition naming it failed
  with `UnknownRealm`.
- Every action a tag-time workflow depends on is now exercised on pull requests
  or named unrehearsable with a reason. A dependabot bump to `setup-oras`
  arrived with 26 green checks, none of which had run the action.
- A workflow that declares a mapping with nothing under it fails the build.
  An empty `env:` stopped `ci.yml` parsing during this release's own
  development: ten jobs failed to register and the pull request showed
  "11 checks, 0 failed", every one from other workflows.

## v0.38.0 — 2026-09-24

*One pin installs the whole composition, a cross-toolchain says what it builds
for, and "nobody vouched" stops being spelled as a name.*

Held deliberately. `REQ-SDKTARGET-001` had been deferred three times — to
v0.36.0, then v0.37.0, then v0.38.0 — and its own text carried a safeguard
saying a fourth would need to be a decision, not a slip. The maintainer chose
to hold the release until it landed. It took a day.

| | before | now |
|---|---|---|
| installing a composed layer | one `varve install` per included layer, by hand, each needing the right realm | one command walks the graph and fetches each from its own realm |
| two cross-toolchains for one host | one identity twice — the deposit refused the layer | identified by the PAIR (host, target) |
| an unproven upstream, ingested on an opt-in | signed as `proof-signer = ""` — nobody vouched, spelled as somebody | the signer is absent, and a blank one is refused under every mechanism |
| `varve-serve` on a composition | "layer X carries no documentation" | reads every layer the pin composes |

### One pin, one command

A pin naming an `[[include]]` installed exactly one layer and told the operator
to install the rest by hand — for a graph the layer already **names**, by the
digest of a signed manifest. `varve install` now walks the composition and
fetches every layer it reaches, each from **its own realm's registry**,
verified against **its own realm's root**. An included layer passes every check
a pinned one does, because `install_by_digest` delegates to the same `install`
rather than re-implementing a shorter list.

The walk is a DAG walk, not a recursion: a digest already on the current path
is a **cycle** and is refused with the path printed; the same digest reached by
two paths is a **diamond** and is visited once. A depth counter alone cannot
tell those apart. `--no-follow-includes` keeps the old behaviour.

### A payload can say what it builds FOR

varve filed every payload under the triple of the machine that **runs** it.
That is the whole story for a compiler you invoke and half of it for a
cross-toolchain: `zephyrproject-rtos/sdk-ng` ships 140 assets named
`toolchain_gnu_<host>_<target>.tar.xz`, and every target for one host carries
the same platform. The four toolchains a realm wants were one identity four
times over.

A payload may now declare a `target` beside its platform; the pair identifies
it, it is signed into the manifest as `eu.pulseengine.target`, the store keys
on it, and `varve inspect` reports
`x86_64-unknown-linux-gnu -> arm-zephyr-eabi`. A payload that declares no
target keeps the exact path it had — the target is the last path component, so
layers installed by an older varve are still found where they were put.

### Nobody vouched is an absent signer, not an empty one

The `pulseengine-wasm` realm could not deposit its first layer. varve refused
its own output:

```
payload 'wac' from bytecodealliance/wac declares proof = "unverified" and also
names proof-signer "" — nothing vouched for these bytes, so naming an identity
that did would be signed, attributable and false.
```

The refusal was right. The producer was wrong: the ingest ladder reported "no
signer" as an **empty string**, and staging wrapped whatever it got in
`Some(..)`. Both halves had tests — the ladder's asserted the signer is `""`,
the renderer's asserted a `None` signer is not emitted — and neither ever ran
the empty string through the code that decides. `Accepted::signer` is now
`Option<String>`, so the broken state cannot be expressed, and the compiler
enumerated every site that had to choose.

The same shape one branch over is closed too: a **verified** mechanism naming a
**blank** signer would have been signed as "cosign verified this, by nobody
named". Refused now, under every mechanism.

### Also

- `varve-serve` and `varve inspect` read the whole composition, not just the
  pinned layer; `inspect` names the realm each payload came from when more than
  one is present.
- The docs say `docker login`, not only `$VARVE_REGISTRY_AUTH` — credentials
  are per **registry**, not per layer.
- CI's fast gates moved to the organisation's own runners (30–70 minutes of
  queueing became seconds); the mutation shards stayed on hosted VMs after
  measurement said a shared host can only serialise them. `cargo mutants` now
  runs under an address-space cap, which fixes a real defect: a memory-runaway
  mutant used to take the whole job with no summary, so the gate could not tell
  "nothing survived" from "nothing ran".

### Deferred, with the reason recorded

`REQ-KEYROLES-001` and `REQ-VERIFYPAR-001` move to v0.39.0. Neither has been
deferred before. Key roles change what a signature *means* and want their own
review; parallel hashing has an unmet precondition of its own — the requirement
says "once a cold measurement says hashing is the cost", and no cold
measurement has been taken.

## v0.37.0 — 2026-09-18

*A realm can say what it composes, and what it ingests without proof.*

Cut early, with two finished items and a waiting consumer, because a second
realm could not deposit its first layer without them. REQ-SDKTARGET-001, key
roles and parallel hashing move to v0.38.0 — deferred, not descoped.

| | before | now |
|---|---|---|
| a realm declaring a composition | impossible — `[[include]]` existed only in a hand-written deposit spec | `layer.toml` declares it, and the digest is signed into the layer |
| `unverified-reason` in a manifest | read by `plan`, ignored by `deposit` | an opt-in wherever it decides anything |
| varve's own upstream scanner | 533 lines, a daily cron, publishing nothing | deleted; the realms scan for themselves |

### Composition had no worked example, and the reason was not documentation

varve has claimed layer composition since early on — one pin, two trust
universes, each layer keeping its own root and cadence. It was implemented,
tested and documented. And **a realm's `layer.toml` could not express it at
all**: `[[include]]` lived only in a hand-written deposit spec, so no layers
repository could produce a composed layer. The only demonstration was a system
test that generated two throwaway roots in a temporary directory and deleted
them.

```toml
[[include]]
digest = "sha256:001480e7…"   # the included layer's SIGNED MANIFEST digest
realm  = "pulseengine"        # whose root verifies it
layer  = "2026.09.4"          # for messages before it is fetched
```

Two refusals are enforced where the manifest is read, because by deposit time an
error costs a published layer id that cannot be reused: an include with **no
`realm`** (verify would fall back to the *pinning project's* root — installing
cleanly, failing verification afterwards, or silently widening trust if the two
roots happen to match), and a **digest that is not one** (a tag would let the
composition drift after signing, which is the single thing an include prevents).

### A stated reason is an opt-in, not decoration

Depositing the first layer of a new realm, varve refused an upstream that
publishes no proof — correctly. But `layer.toml` already carried
`unverified-reason` for it, and `varve-producer plan` had just printed *"3
release(s) carry NO proof of origin (opt-in recorded)"*.

`plan` read the manifest; `deposit` read only the `UNVERIFIED_INGEST`
environment variable. The field parsed, displayed, and was **inert at the one
moment it decides anything** — and a realm that stated its reason in a reviewed,
committed file, where it gets signed into the layer, was told to set an ambient
environment variable instead.

`ingest::optins_in_force` is now the single answer. The manifest wins a conflict
(it is the reviewed record; the environment is unreviewable), and the
environment can still name a repository the manifest does not.

### The migration finished

`pulseengine-layers` holds the manifest and the key, consumes a released
assembler, and since 2026-09-18 scans and deposits unattended. So varve's own
`scan-upstream.sh` (533 lines), `upstream-mechanism.sh`, `scan-upstream.yml` and
their system test were not a smaller version of that pipeline but an unused copy
of it, inside the tool the realm consumes. Deleted.

Two rivet artifacts pointed at them and were deprecated rather than dropped:
**REQ-ROLLING-001**, whose second clause — *"publishing it stays a deliberate
act"* — was **reversed** by DD-030 rather than met, and **VER-ROLLING-001**,
every step of which ran a file this release deletes.

### Falsification

Each of these would refute a claim above:

- Put `[[include]]` in a `layer.toml`, deposit it, and find no `layer`-kind
  entry in the signed manifest.
- Deposit an include with no `realm` and watch it succeed.
- Put `unverified-reason` in a manifest, deposit without `UNVERIFIED_INGEST`
  set, and watch varve still refuse.
- Find any file in this release that still scans upstreams from varve's own
  repository.

### Requirement status

`REQ-LAYERREPO-001` is **verified**, on evidence that is deliberately an
inspection rather than a test: no CI job in this repository can demonstrate that
two *other* repositories assemble and publish layers. The record names both —
`pulseengine-layers` (layers 2026.09.4 and 2026.09.5, the second deposited with
no person in the loop) and `wasm-layers`, which stood up from the same tooling in
a day and whose deposit refused twice for reasons varve is supposed to refuse
for.

## v0.36.0 — 2026-09-18

*A layer can carry the crate and its documentation; verify says where its time goes.*

v0.35.0 taught a layer to carry documentation. This release makes that reach a
reader — and fixes the reason it would not have.

| | before | now |
|---|---|---|
| a `[[docs]]` entry built by varve-producer | deposited UNLABELLED — signed as a plain tool | signed as documentation, with its format |
| a realm declaring a crate | impossible: `layer.toml` had no `[[crate]]` | declared, planned, staged, signed as `kind = "crate"` |
| a crate's bytes | only on crates.io | a release asset under the same cosign signature |
| API documentation | not published at all | `<crate>-<version>-rustdoc.tar.gz`, per published crate |
| asking for a crate's docs | guess which document it is | `varve export-docs --for varve-core` |
| "verify is slow" | a guess about parallelism | measured by stage: 83% is hashing |

### The defect this release exists to fix

`varve-producer` staged a `[[docs]]` entry and then wrote its deposit spec with
**no kind and no format**. `varve deposit` therefore signed every
producer-built document as an ordinary tool, and `varve export-docs` found
nothing in a layer that carried documentation.

Every link in that chain had tests. The system test proved deposit → install →
export end to end — **from a hand-written spec**. Nothing ever fed a spec the
producer wrote into a deposit, so the one broken link was the one nothing
crossed. The gap was found while adding crates, whose kind would have fallen
through the same `_ => None`.

The fix is one exhaustive mapping, so a new payload kind now fails to compile
rather than shipping unlabelled, and an end-to-end test that starts at
`layer.toml` text rather than at a fixture of the producer's output.

Nothing shipped a documentation layer before this, so no published layer is
affected — but a layer built with varve-producer 0.35.0 would have been.

### A layer can carry a crate

`layer.toml` gains `[[crate]]`, shaped like `[[docs]]`: one
platform-independent payload, default asset `<name>-%V.crate` (what `cargo
package` writes), per-platform templates refused. The bytes are stored
unmodified, because their sha256 is the checksum a Cargo registry index
records.

The crate is ingested from a **varve release asset**, not from crates.io, so it
is proven by cosign over `SHA256SUMS.txt` like every other payload rather than
acquiring a second trust path. That rests on `cargo package` being
reproducible, which was measured first: packaging tag v0.35.0 on a developer
machine produced `varve-core` and `varve` tarballs byte-identical to what
crates.io serves. A `crate-identity` job re-checks it on every tag, comparing
the signed sums against the registry index.

### Documentation of something

A document can name the payload it documents — `documents = "varve-core"` on a
crate's rustdoc — and that name is signed into the layer. `varve export-docs
--for varve-core` answers with the document that *says* it documents the crate,
never with one that merely has a similar name.

`varve deposit` refuses a `documents` naming no payload of the layer: a typo
signs exactly as cleanly as the right name, and would then answer every such
question with nothing. A document cannot document another document or itself.

rustdoc ships as **tar.gz, not zip**, against the earlier recommendation and
because of a measurement: varve's rustdoc is 16 MB in 811 files, 3.7 MB
compressed; zip -9 of the same tree is 17% *larger*, and decompressing all of
it takes about 10 ms, which `varve-serve` pays once at start. Zip's random
access earns its dependency at hundreds of megabytes, not here, and the format
is declared — so adding it later is additive.

### verify says where its time went

`varve verify --timing` attributes read, hash, signature and manifest on
**stderr**, on the real verification path rather than in a benchmark. Nothing is
checked differently: every payload is still digested in full, and stdout still
carries only the verdict.

Measured on a 2 GiB payload: **0.89 s total, of which hashing is 0.74 s (83%)**
at 2.70 GiB/s, reading 0.14 s. So if verify is to get faster, the hash is what
to parallelise — the opposite of the first guess, and now a measurement.

Two things are stated rather than claimed: no genuinely cold-cache figure was
obtained (macOS `purge` needs root, and evicting with 20 GiB of unrelated reads
on a 16 GiB machine did not work — the "cold" run still read at cache speed),
and the ~9 s of varve#141 remains unexplained by these numbers. The 2 GiB peak
RSS of the pre-streaming path on a 16 GiB machine is the leading hypothesis,
unconfirmed.

There is no `decompress` stage because verify never decompresses: a payload is
hashed exactly as signed, which is what keeps the digest re-derivable.

### Falsification

Each of these would refute a claim above:

- Build a layer with a `[[docs]]` entry using this varve-producer, install it,
  and find `varve export-docs` reporting no documentation.
- `cargo package -p varve-core` at tag v0.36.0 and find the sha256 differing
  from the `cksum` in the crates.io index for 0.36.0.
- Deposit a document whose `documents` names a payload the layer does not carry
  and watch it succeed.
- `varve export-docs --for varve-core` on a layer where a *differently named*
  document documents that crate, and find the wrong document exported.
- `varve verify --timing` on a multi-gigabyte layer where read time exceeds hash
  time — which would make the parallelise-the-hash conclusion wrong for that
  shape.

### Requirement status, stated honestly

`REQ-VERIFYSTREAM-001` is **verified**. Two are deliberately held at
**implemented**, because their remaining evidence is not something this
repository can produce:

- `REQ-LAYERDOCS-001` — no released varve has produced a rustdoc archive yet;
  that step runs on a tag. "The workflow was green" is not "the artifact
  exists".
- `REQ-CRATEPAYLOAD-001` clause 3 — varve's crate is carried by the
  **pulseengine** layer, which `pulseengine/pulseengine-layers` builds; that
  pin and merge belong to the maintainer.

## v0.35.0 — 2026-09-16

*A layer carries its documentation, and a reader does not pay for a copy.*

A layer pins exact versions and, until now, said nothing about how to use them.
Tools that embed their own documentation answer for themselves. This release is
for the documentation **nothing can be asked for** — the handbook, the
traceability report, the rustdoc for a crate consumed air-gapped.

| | before | now |
|---|---|---|
| documentation for a pinned toolchain | not carried at all | a verified payload with a declared format |
| what a document IS | inferred from a file name, if at all | declared, and signed into the manifest |
| where a reader starts | whichever `index.html` looked right | declared, and checked at deposit |
| reading it | export a copy, then serve it yourself | `varve-serve`, copying nothing |

### Not a new idea, and worth saying so

`criticalup doc` shipped in January 2025 and `ferrocene-docs-xxx` installs as a
first-class package beside the compiler. **Documentation as a pinned,
version-matching payload is not a category varve invents**, and no claim of
novelty is made here. What is arguably ours is narrower: a declared format and
entry point as manifest metadata (no precedent found either way — unproven
rather than established), OCI as the substrate, documentation reachable without
a customer login, and multi-tool realms, which criticalup rules out.

The ergonomics were worth copying outright: `criticalup doc` takes no arguments.
With one document, neither `varve-serve` nor `varve export-docs` needs a
selector — a reader has already said which layer they want by pinning it, and
asking again is asking twice. With several, both refuse rather than guess, and
name what the layer carries.

### Declared, never sniffed

`format` is `html | rustdoc | pdf | markdown | reqif`, stated by the manifest
and signed into the layer. An extension-based guess is right almost always,
which is exactly what makes the one wrong case arrive as a puzzle rather than an
error — and the format is what decides how a document is opened. An unknown
format is refused, naming the bad value.

`rustdoc` is its own format rather than `html`: generated instead of authored,
versioned with the crate it documents, and answering a different question. "Show
me the API" is not "show me the handbook", which only works if they are
different values to filter on.

The **entry point is declared too, and verified at deposit** — it travels as the
plan's `contains`, so a manifest naming an entry the payload lacks fails while
it can still be fixed, rather than as a reader's 404. The bytes would hash and
verify perfectly on the way to that 404, because what is wrong is content, not
integrity.

### Reading costs nothing

The store keeps the archive exactly as published and never unpacks it: the
stored bytes must stay identical to what the signature covers, or `varve verify`
cannot re-derive the digest. So the saving is on the read path. `varve-serve`
reads one file out of the archive in place — nothing written, nothing
duplicated, and nothing to go stale when the pin moves. `varve export-docs`
remains for when a copy on disk is genuinely wanted, and costs space only then.

### `varve-serve` — a third binary, deliberately

`varve` decides whether a toolchain can be trusted. Giving it a listening socket
would widen the surface of exactly the thing whose smallness is the argument. So
the viewer ships beside it — one repository, one release, one signature — and a
realm carries it or does not.

Two properties are structural rather than careful:

- **Path traversal is impossible, not prevented.** Pages are held in memory,
  read once at startup; nothing opens a file in response to a request.
  `/../../etc/passwd` is simply not a page in the document. A test asserts it,
  so a later change to serving from disk must break that test first.
- **Loopback only.** `127.0.0.1`, with no flag to change it.

Its security topic states the uncomfortable part outright, because someone
deciding whether to run a listening process is owed it: a document is not inert
data. HTML and JavaScript are executed by a browser from a more trusted origin
than a website. varve verifies the bytes are the ones the realm signed and
cannot verify what they do — and today one flat root signs both the document and
the compiler (varve#148).

### What mutation testing changed

Not a test — the design. The first cut of the viewer put the request decision
and the socket writing in one function, and `cargo mutants` missed **19 of 51**:
every mutant inside it survived, because nothing could call it without opening a
socket. Extracting the decision into a pure `resolve_request` took that to zero,
and immediately exposed a real inconsistency — `Resolution::Page` carried
`/a/b.css` for a named page and `index.html` for the entry, two spellings of one
thing, fixed in the code rather than worked around in the test.

The crate is lib+bin for the same reason: the gate's kill criteria are
`--workspace --lib`, so logic in a binary crate is unreachable by any mutant.
`http.rs` is the only file in the workspace that parses input arriving over a
socket, so it lives in the library and is gated.

### The gates that caught this work

Four fired on changes nobody planted, which is the first time that has happened
at this rate:

- the **docs-coverage** gate demanded a topic for `export-docs`;
- **mutation-scope** refused each new source file until it was gated or declared;
- **REQ-SYSTEST-002** refused to let a new export adapter ship without a system
  test — and that system test then failed immediately on a real defect;
- the **shipped-binary** gate required `varve-serve` to carry its own
  documentation gate, which in turn had to enumerate flags rather than
  subcommands, because a subcommand-shaped gate on a binary with none would pass
  unconditionally.

That system-test failure is the one worth repeating. `safe_member_path` refused
any path beginning `./` — but that is how GNU tar writes a member when the
archive is made from `.`, and **varve's own traceability bundle is entirely
`./index.html`, `./_assets/…`**. So `export-docs` would have failed on the first
real artifact it was pointed at, and `export-sdk` carried the same latent defect.
Every unit test missed it for one repeatable reason: they built member lists by
hand, and nobody writes `./` by hand.

### Falsification

```sh
# a document is carried, installed and readable — end to end, against a real layer
tools/systest/deposit-layer.sh

# the viewer reads the store with nothing exported
varve-serve --check

# `./x` is tar convention; `./../x` is still an escape
cargo test -p varve-core --lib safe_path_probe

# both renderings of `inspect` report the same documents
cargo test -p varve --bin varve both_renderings_report_the_same_documents
```

## v0.34.3 — 2026-09-10

*Two releases never reached crates.io, and the gate that knew ran too late.*

`varve` depends on `varve-core` by path **and** by version:

```toml
varve-core = { path = "crates/varve-core", version = "0.34.3" }
```

`cargo package` embeds that requirement, so a stale pin means the published
crate asks for a `varve-core` it was never built against. `cargo publish`
refuses — correctly.

A release bumps the workspace `version`, and the pin is easy to leave behind:
`cargo update -w` does not touch it, because it is a requirement, not a lock
entry. **v0.34.1 and v0.34.2 both shipped GitHub releases and both failed to
publish**, leaving crates.io stranded at `0.34.0` while two tags said otherwise.
The binaries, the signed sums and the layer were all fine; only the registry
was behind.

The invariant was already checked — in `publish-crates.yml`, which runs **only
on a tag**. A tag is the point of no return: by the time that gate spoke, the
version was cut and the binaries were published, and the only remedy was
another release. The check was right. Where it ran was wrong.

`manifestversions.rs` asserts it with `cargo test`, on every pull request and
every local run, before a version can be tagged rather than after. The workflow
keeps its own copy of the tag-vs-workspace half, which no unit test can see.

Note the shape, because it is the fourth time this week: an invariant that was
real, correct, and enforced somewhere that could not act on it in time.

### Falsification

```sh
# bump the workspace version without the pin, then:
cargo test -p varve-core --lib the_workspace_version_and_the_internal_dependency_pin_agree
```

## v0.34.2 — 2026-09-10

*Two commands could not reach the realm at all.*

Reported by a user with a correct pin and a correct `varve-realms.toml`:

```
$ varve self-update
error: self-update needs the trust root … set VARVE_TRUST_ROOT or pin a realm:
no trust root configured.

The zero-config path is a realm: add `realm = "pulseengine"` to your varve.toml …
```

They had. The command advised the fix it does not implement.

`self-update` and `self-verify` resolved the root through `trust_root_bytes()`,
which reads **only** `VARVE_TRUST_ROOT`. The word "realm" occurs five times in
that function — every one inside the error string, none in the resolution.
`install`, `which` and `inspect` were always fine: they go through
`ctx_root_bytes`, which takes the realm's root when a project pins one. Two code
paths for one decision, and only one taught the rule — the same shape as the
two-assembler divergence and the hub staging path in v0.34.1.

`self-update` hid it further by skipping the root entirely when the binary is
already current, so **the command works right up until it has something to do.**
It was reported against a stale binary, but the defect is version-independent:
any realm-only project hits it the moment an update exists.

`root_bytes_here(store)` now serves code that holds no `ProjectCtx`. The
fallback is deliberately narrow: a **pinned** project resolves through
`project_ctx` and any failure propagates, because a realm's root is
authoritative and must not quietly degrade to whatever the ambient environment
says. A malformed realms file is an error, not an invitation to trust
`VARVE_TRUST_ROOT`. Only the absence of a pin reaches the environment at all.

### The guard is the class, not the instance

`no_command_resolves_a_trust_root_without_consulting_the_realm` walks `main.rs`,
attributes every call of the env-only reader to its enclosing function, and
fails naming any that is not an allowed resolver. **It found `self-verify`,
which nobody had reported.** A future command that reaches for the env-only
helper fails the build until it is changed or listed with a reason.

### Falsification

```sh
# in a project pinning a realm, with VARVE_TRUST_ROOT unset:
varve self-verify --archive varve-vX.Y.Z-<triple>.tar.gz --envelope SHA256SUMS.txt.dsse.json
#   before: error: no trust root configured
#   after:  … verified against the signed release sums

cargo test -p varve --bin varve no_command_resolves_a_trust_root_without_consulting_the_realm
```

## v0.34.1 — 2026-09-10

*The hub fix wrote to one directory and read from another.*

v0.34.0 taught `varve-producer` that a hub's release tag and payload version are
different strings. It taught the fetch, the `%R` expansion, the per-release
verification grouping and the recorded provenance — and missed the staging path.
The bytes were downloaded into a directory named after the release and looked
for in one named after the version:

```
Error: unpacking with-device-0.2.2-aarch64-apple-darwin.tar.gz with tar:
  …/downloads/pulseengine__jess/0.2.2/with-device-0.2.2-aarch64-apple-darwin.tar.gz:
  Cannot open: No such file or directory
```

`release_dir`'s own doc comment predicts this failure — "the symptom would be a
missing file rather than anything naming the real cause" — and the call site
carried the comment *"the same function the downloader used, not a second copy
of the convention."* It was the same function. It was passed a different field.

Sharing a convention is not the same as sharing a value, so the fix removes the
choice rather than correcting it. `source::plan_download_dir(root, plan)` takes
the **plan** instead of loose strings and decides the field once; `release_dir`
is now crate-private, so the binary cannot reach the version-keyed form at all.
Reintroducing the old line fails to compile with `E0603` — verified, not assumed.

Every payload except a hub has `release == version`, which is why this agreed by
accident everywhere else and no unit test noticed the two were computed from
different fields. The regression test ties them together explicitly: it asks
`by_release` what the downloader was given and asserts staging reads that same
directory.

### Falsification

```sh
cargo test -p varve-producer --lib a_hub_is_staged_from_the_directory_its_bytes_were_downloaded_into
```

## v0.34.0 — 2026-09-10

*The release that fixes the gates.*

v0.33.0 shipped four capabilities that were complete, tested and carried by no
artifact — a fifth found inside the fix for the fourth, and a **sixth found by
running the fixed producer against a real realm.** Behind them was one pattern:
**each gate was real, worked, and had a boundary nothing checked.** This release
checks the boundaries.

| | before | now |
|---|---|---|
| a manifest field | implemented in one assembler of two | both must resolve it the same way |
| an ingestion mechanism the encoding can't carry | silently dropped | refused at the boundary |
| the mutation gate's scope | a hand-kept list | every file gated or declared, with a reason |
| the docs gate's reach | 1 of 2 shipped binaries | every binary, enumerated |
| `verified` in rivet | a hand-typed field, warned about | an error if nothing backs it |
| what moved upstream | a dead daily script in the wrong repo | `varve-producer scan`, tested |

### The mutation gate covers what it says

The file list lived in `ci.yml` and nothing checked it for completeness, so
coverage drifted as files gained trust decisions. `linestatus.rs` gained the
two-document preference in v0.33.0, nobody noticed it was outside the gate, and
a mutant permitting **yank suppression** survived until someone chose to run the
tool by hand. Choosing to look is not a control.

Measured properly: **63 source files, 34 gated, 29 not** — the requirement had
said "16 of 39", having counted one crate. Every file is now gated or declared
in `mutation-scope.toml` with one of three reasons, and a file that is neither
**fails**. `not-yet` is deliberately legitimate: honest debt, counted every run
so it cannot go quiet, capped with a cap that only ratchets down.

### The producer documents itself

`varve-producer` had nine subcommands and zero topics while being the program
other repositories' CI actually runs. It now carries its own embedded docs and
its own coverage gate — and the check **enumerates shipped binaries** rather
than naming the second one, so a third fails the build until it has one.

### `verified` means connected to evidence

`rivet validate` reported a disconnected artifact as a warning among 212, so the
one that mattered was invisible. An unsupported status now fails. Evidence is a
source marker **or** an incoming `verifies` edge — a marker discharges a property
of the code, an edge discharges a property of the pipeline that no unit test can
assert. Demanding a marker for those would push someone to write a fake test.

### A field the manifest accepted and the planner ignored

v0.33.0 gave `[[tool]]` a `release` key so a **hub** — a repository that tags
`v0.7.2` and ships `with-device` at `0.2.2` — could state the tag to fetch
separately from the version the payload answers to. The field parsed, was
documented with the exact failure it prevents, and `REQ-PAYLOADID-001` was
marked `verified`.

**varve has two assemblers, and the field was taught to one of them.**
`varve layer-spec` — which encodes a manifest into the environment the older
shell assembler reads — implemented `release` completely, fetch tag and the
fifth positional field both. `varve-producer`, the assembler realms actually
run, never read it: `plan_tool` took the fetch tag, the `%R` expansion, the
per-release verification grouping and the recorded `source.release` all from
`version`.

So the realm was edited to carry `with-device` again, using the field added for
exactly that, and the deposit asked `pulseengine/jess` for a release tagged
`0.2.2`, which does not exist. The payload stayed missing — the outcome the
requirement exists to prevent, reached through the field added to prevent it.

The evidence behind `verified` was real and proved the wrong thing: markers on
tests that exercised the encoder and the **parser**, never the planner. A
capability is not shipped when one path implements it; it is shipped when the
path in production carries it.

`PayloadPlan` now carries `release` beside `version`, `%R` and `%V` read
different strings, `varve-producer plan` prints the tag whenever it differs from
the version, and `assets` takes `--release`. The guard is general rather than
specific to this field: **`no_optional_manifest_field_is_inert`** sets every
optional `ManifestTool` field to a distinctive value and asserts each is
observable in the plan, so a field added without being consumed fails the build.
And **`both_assemblers_resolve_the_same_fetch_tag`** holds the two assemblers to
the same answer, because the divergence — not the missing field — is what let a
correct manifest fail a deposit.

Asking that question of the other fields found a second divergence, and a worse
one. `layer-spec` correctly **refuses** an `sdk` payload, whose layout the
encoding cannot express — but it silently **dropped** `upstream-sums`, emitting
an entry byte-identical to one that never declared it. That field is not a name,
it is the mechanism that vouches for the release: the shell assembler would look
for a cosign bundle and an attestation, find neither, and ingest the payload with
no proof at all, while every other field survived the trip and the entry looked
ordinary. It now refuses, the way the `sdk` case already did. Nothing in CI runs
`layer-spec` and no realm manifest declares `upstream-sums` today, so this closed
a live hazard rather than an outage.

### Knowing what moved

`varve-producer scan` and `next-layer` are the Rust replacement for a daily
shell script that lives in the wrong repository, reads pins from a legacy
workflow's env encoding, and had been failing for three days where nobody looks.
An upstream that cannot be **asked** is an error, never "nothing moved": a realm
that stops receiving releases while every check stays green is the failure nobody
notices.

**The replacement is not yet the incumbent.** `tools/scan-upstream.sh` and
`.github/workflows/scan-upstream.yml` still exist here and still run on cron,
still scanning the upstreams named by varve's own legacy `deposit-layer.yml`
rather than the realm's `layer.toml` — and still failing on a four-field
`TARBALL_TOOLS` entry they cannot parse. They cannot be deleted yet: the realm
repository has to take the job over first, or there would be no scanner at all.
Retiring them belongs to the release that lands the realm-side scanner (varve#142).

### What mutation testing found, in this release's own new code

- **The docs gate could not fail.** `coverage_gaps` was replaceable by `vec![]` —
  the only test asserted the real CLI has no gaps, which an empty list satisfies
  for everything.
- **A calendar was smoke-tested.** Hand-rolled date arithmetic covered by a test
  asserting only the *shape* of the output; twenty-four mutations passed it.
  Expectations are now known instants cross-checked against `date -u -r`.
- **The scanner asked github.com whatever the forge said**, and later compared a
  payload version against a release tag, and walked `tools` but not `vsix` —
  each found by pointing it at a real manifest rather than a fixture.

### Falsification

```sh
# a file that is neither gated nor declared fails
touch crates/varve-core/src/probe.rs && cargo test -p varve-core mutation_scope

# a `verified` requirement with nothing behind it fails
python3 tools/trace-gate.py

# every shipped binary has a docs gate
varve-producer docs check --coverage --strict

# a hub is fetched by its tag, not its version — and no field is inert
cargo test -p varve-producer --lib a_hub_payload_is_fetched_by_its_release_tag
cargo test -p varve-producer --lib no_optional_manifest_field_is_inert

# the two assemblers agree on which tag gets fetched
cargo test -p varve-producer --lib both_assemblers_resolve_the_same_fetch_tag

# a verification mechanism the encoding cannot carry stops, rather than vanishing
varve layer-spec --manifest a-manifest-declaring-upstream-sums.toml
```

## v0.33.0 — 2026-09-09

*SDKs, payload identity, corrections after publication, and a rotation that
explains itself.*

| | before | now |
|---|---|---|
| an `sdk` payload | a tree varve could not carry | deposited whole, exported relocated |
| a payload's identity | its repository's name | its own name and version |
| `.tar.xz` / `.tar.bz2` | opened by neither half | opened by both |
| upstream sums nobody signed | `unverified`, or nothing | `upstream-sums`, a named rung |
| a published layer | could not be spoken about | corrected under the line's own tag |
| a rotated root | `No valid signatures` | says which root, when, and what to do |
| asking varve from Rust | absence and failure looked alike | seven distinct types |
| carry-forward | decided, then inert | fetched from the destination registry |

### Saying something about a layer after it is published

A yank, an advisory and a support-window correction are one act, and varve
could perform none of them. The baseline lives as a blob inside a **layer's**
manifest, so correcting it means re-pushing that manifest with a different blob
— the republish `deposit` refuses. **Yanking a layer must not require mutating
it.**

Corrections now go under `line-status-<line>`, mirroring `line-index-<line>`.
The load-bearing rule is **verify first, rank second**: ranking two documents by
counter before checking signatures would let whoever serves the tag pick the
winner by writing a large number. A stale tag document cannot walk a consumer
backwards, an unverifiable one is discarded rather than fatal, and an
**equal-counter** document cannot displace the baseline — that last one is a
yank-suppression vector, found by mutation testing.

Clause 5 — publishing the line index — is deliberately not done. Deriving its
layer list from the registry's own tag listing would be *vacuous*: a hiding
registry omits the layer from both, they agree, and nothing is reported. It
lands where deposits now live (DD-027).

### A retired root explains itself

Measured the day after the v0.32.1 rotation. A consumer who took the new realms
file without moving their pin got `No valid signatures` — indistinguishable
from a forgery — while their installed layers lost their realm name in `varve
list`. Two symptoms, neither naming the cause.

A realm may now declare `retired-roots`, and **varve's own realms file declares
the root it just retired**. It changes the message, never the verdict: a
stranger's signature still gets the plain error, and listing the live root as
retired is refused at parse.

**This is not key rotation.** Nothing signs "this new root replaces the old
one", and `docs threat-model` still says so. Signed succession was rejected on
evidence: it requires still holding the old key, and the whole reason v0.32.1
happened is that ours was unreadable. The lesson, now in `docs root-ceremony`:
**rotate while you still hold the key** — a root you cannot use is one you have
already partly lost.

### Asking varve a question from Rust

`varve_core::consumer::payload_status` returns `Verified`, `AbsentFromLayer`,
`NoEntryForPlatform`, `MissingFromStore`, `DigestMismatch`, `LayerNotAuthentic`
or `Unreadable`. The trust root is a **parameter**, not a second call — "call
verify first" is the shell contract wearing types, and forgetting it fails
open. See `varve docs consumer-api`.

This exists because a consumer reported four failures of the CLI contract in one
day, every one a *consumption* failure where absence and failure arrived looking
alike — an `objcopy` that wrote nothing, `[ "" -gt N ]` erroring *and*
evaluating false, and a script printing `ok` on a file it never parsed.

### The realm moved to its own namespace

`oci://ghcr.io/pulseengine/layers`. The old path was a package owned by the
**varve** repository while the layers are produced by another, so publishing
needed a cross-repo grant — and the first deposit failed on exactly that.
Moving it removes the permission as a concept. Free now and a second migration
later, because the rotation already requires a new realms file and there are
zero layers published under the new root. The old realm keeps its old root
*and* old registry, fully disjoint.

### What the clean-room review found

A cold verifier was asked to refute eleven claims. It confirmed ten and
**refuted the eleventh: the carry-forward shipped in this release was inert.**

varve's digests are bare hex; an OCI reference needs the algorithm. The bare
form died at *reference parsing*, before any network call, and every carried
payload silently became a full upstream download while the operator was told
"registry blob could not be reused" — blaming the registry for a bug in the
caller.

213 green tests and zero mutation survivors missed it, because `registry.rs`
had no test for those functions and every carry-forward test used a fake keyed
on bare hex: the fakes agreed with the caller and neither agreed with oras. The
file **was already in the mutation gate.** A mutant can only be killed by a
test, so *presence in a gate is not coverage by it.*

Fixed, with the tests whose absence let it through. Three further findings from
the same review — a self-contradictory version error, a test claiming more than
it proved, and a stale comment — are fixed too.

### Falsification

```sh
# corrections cannot rewrite a layer
varve docs attach-status | grep -A2 "on a registry"

# a retired root explains but never accepts
varve install --from <layer signed by a retired root>   # exit 1, and says why

# the consumer API cannot report tampering as absence
cargo test -p varve-core a_tampered_payload_is_a_digest_mismatch_and_never_an_absence
```

## v0.32.1 — 2026-09-07

*The provisional rolling root is rotated. Every layer published before this
release stops verifying against it, on purpose.*

**Read this before upgrading `varve-realms.toml`.** The code in this release is
unchanged from v0.32.0 — no behaviour, no CLI, no format. What changed is the
key the `pulseengine` realm names, and that is a bigger event than the version
number suggests. The patch number describes the tool; this section describes
the break.

| | before | now |
|---|---|---|
| rolling trust root | `4e771dc6…` | `7d3b892e…` |
| store namespace | `realms/…` under the old root | `realms/a8ca9eb8fec663e6` |
| layers 2026.08.0 – 2026.09.1 | verify | **do not verify against the new root** |
| the two committed copies of the root | never compared | compared, in a test that fails the build |

### Why the root was rotated rather than recovered

It existed only as a write-only GitHub Actions secret in this repository,
created 2026-08-07, never copied anywhere. GitHub secrets cannot be read back
by anyone, including the org owner — so nobody held it and nobody could move
it. That is [#110](https://github.com/pulseengine/varve/issues/110), filed
three weeks earlier as a risk, and collected here as a fact: it blocked
`pulseengine-layers`, which needs the same key to deposit, and there was no way
to give it one.

`varve-realms.toml` has always said this root is **provisional until the v1.0
ceremony**, so this is the planned event happening sooner, not a promise
broken. The alternative — a workflow that decrypts the secret out to its owner
— would have manufactured a durable copy and a reusable exfiltration path in
order to postpone a rotation that was already scheduled.

The new key was generated by the maintainer, offline. Only its public half is
published.

### What you have to do

Nothing, if you keep the realms file you already have. An old pin against an
old realm keeps working; nothing you have installed is corrupted, and because
the store partitions by root the new realm lands in its own namespace and
cannot collide with it.

If you take the new `varve-realms.toml`, you must **also move your pin to a
layer signed by the new root, in the same change**. Taking the new file alone
leaves you pinned to a layer your realm can no longer verify, and you will get:

```
error: manifest signature verification failed: … No valid signatures
```

The first layer signed by the new root is `2026.09.2`. Until it is published,
the correct action for a consumer is to do nothing.

### The gap the rotation exposed — REQ-ROTATE-001

varve commits the rolling root **twice**: as key material in
`trust-roots/rolling.pub`, shipped as a release asset and used by
`deposit-layer.yml` as `VARVE_TRUST_ROOT`, and as a fingerprint in
`varve-realms.toml`, which consumers download and which outranks the
environment. **Nothing compared them.**

A half-finished rotation fails in the worst available way: CI signs a deposit
against the key *file* and verifies it against that same file, so the deposit
passes green — while every consumer resolving the *realm* rejects the identical
layer as unsigned. The failure surfaces downstream, in someone else's
repository, after the release has shipped.

This release adds the missing oracle. It runs the real realm parser over the
real committed file, so it checks what a consumer would load rather than what a
string search suggests is present. It was confirmed red against a realms file
rotated on its own, and green only when both halves agree.

A third copy — the key quoted in the documentation — has been pinned since
REQ-DOCS-002, which exists because that copy drifted once: a review found a
docs topic teaching a fabricated 64-hex value under a heading promising every
file was literal. The realm copy had drifted zero times and had zero tests.
Those are not the same thing, and this release stops treating them as if they
were.

### The lesson

Not "rotate keys". It is that **a root which cannot be backed up or moved is a
root you will eventually lose** — and that the issue predicting exactly this
sat open while the thing it predicted happened.

## v0.32.0 — 2026-09-05

*A layer id means one thing, from more than one place, for a stated time.*

Three of these came from real incidents rather than a wish list, and two of
them close gaps where a capability already existed and quietly promised
something no artifact carried.

| | before | now |
|---|---|---|
| a layer id | could be published twice, under different bytes | one set of bytes, enforced before the push |
| a realm | exactly one registry; an outage meant nobody could install | an ordered list of sources |
| a support window | signed, printed, and **never once set** | derived from the channel, refused if absent |
| a fresh machine | accepted any counter on a line it had never seen | refuses below the realm's signed floor |
| the assembler | shipped, but obtainable only by improvising | documented, verified-before-extract, with its own SBOM |

### The layer id that named two things

`rolling` republished `2026.08.4` overnight and every name-only pin on it
stopped resolving — gale's shimmed tools failed with *"installed more than once
under different digests"*. varve's **consumer** side behaved correctly and is
why it was caught; once two digests exist under one name, no consumer-side care
repairs it.

Measured before writing anything: the same deposit spec, deposited twice with
`issued-at` one second apart, yields two different manifest digests; with the
same `issued-at` it reproduces exactly. The deposit was already deterministic
*given its inputs* — nothing stopped an id being **published** twice. So
`varve-producer publish-check` asks the registry before any write, and refuses.

The check lives in the producer, not in `varve deposit`, because deposit
contacts no network by design and buying a publisher-side fix with that
property would be a bad trade. A test asserts the deposit path gained no HTTP
client.

### A support window that was signed and never populated

`support-until` shipped **verified** in v0.5.0 — DSSE-signed, round-tripped,
printed by `varve status`. Nothing ever set it, so every layer varve published
said *"no stated support window"* while the docs promised one. It was never
parsed either, so `"2028-13-45"` would have signed cleanly — which is why
"warn when the window has passed" was not implementable.

A capability nobody populates is worse than a missing one: the code, the tests
and the documentation all imply a guarantee no artifact carries.

Now derived from the channel (`rolling` 6 months, `qualified` 24) rather than
typed per release, `sign-status` refuses a document without one, and `varve
status` reports where the layer **stands**. Past the window varve **warns and
does not refuse** — the bytes verify exactly as before; what changed is that
nobody has undertaken to publish advisories. A tool that bricks a working build
over a date gets removed from the build, and then it protects nobody.

### First contact

A machine with no high-water mark accepted any counter on a line it had never
seen. That is the one moment anti-rollback protects nobody, and the moment
worth attacking — a fresh checkout, a new CI runner and a new laptop are each a
first contact, so "first contact is rare" is false in exactly the environments
varve is built for. The realm now signs a per-line floor.

### Added

- **`varve-producer publish-check`** (`REQ-IMMUTABLE-001`) — refuses to
  republish a layer id under different bytes; an idempotent no-op when the
  digest matches, so a re-run is safe rather than lucky.
- **`mirrors` in `varve-realms.toml`** (`REQ-MIRROR-001`) — ordered sources per
  realm. Safe by construction, and that is the point: a layer is accepted
  because its manifest verifies against the realm root, so a registry is
  transport, not authority. A tampered mirror fails the signature check; a
  truncated one fails the digest check. Availability widens, the trust surface
  does not.
- **`varve support-horizon`** (`REQ-SUPPORTUNTIL-001`) and a signed
  `min-counter` floor (`REQ-FIRSTCONTACT-001`).
- **A documented, verifying install path for the assembler**
  (`REQ-PRODUCERGET-001`), its own CycloneDX SBOM, and `build-env.txt` finally
  covered by `SHA256SUMS.txt`.

### Fixed — found by clean-room review of v0.31.0

- **The release gate's zero-producer diagnostic was dead code.** Under `set
  -euo pipefail`, `ls <glob> | wc -l` aborts the step when the glob matches
  nothing, so a release shipping no assembler failed with **no explanation at
  all**. My own check had run in zsh without `set -e`.
- **`build-env.txt` was covered by nothing** — written after the checksums, so
  the one asset describing how everything else was built had no integrity
  binding. Its `cosign:` line also recorded a row of ASCII-art underscores
  instead of a version.
- **One SBOM covered only `varve`** — 172 components, none of them the
  assembler.
- **The README told users `cargo install varve` was unavailable**, which it has
  not been since v0.26.0.

### Fixed — found by clean-room review of this release

- **`publish-check` reported "publish" for registries that never answered.**
  Absence was inferred from oras's error *text*, and oras echoes the reference
  and URL it was given — so a port (`:4040`), a repository path (`org/b-404`)
  or a layer id (`2026.09.404`) containing `404` turned an unreachable registry
  into "nothing is published here". A Go TCP error quotes the local ephemeral
  port, so roughly one connection reset in two hundred would have hit it.
  Absence is now **established** by an authoritative tag listing, never
  inferred; no error text is parsed anywhere.
- The `denied` veto was GHCR-specific: Harbor and Artifactory answer a bare
  `NAME_UNKNOWN` for repositories a token cannot see.
- `--digest ""` reached `verdict: publish` (an unset shell variable arrives as
  an empty string); `--format YAML` silently produced human output; blobs were
  pushed **before** the check, so a refused publish still left bytes behind;
  and two dispatches of one layer id would both push.

### Changed

- The mutation gate is **sharded by crate**. 705 mutants in one serial job had
  been silently hitting the 60-minute cap — which reports *nothing* rather than
  reporting a survivor, so zero-survivor went unverified while the check looked
  like it had gone red for a reason. The name the branch ruleset requires now
  sits on an aggregator, so resharding cannot orphan the required check.

### Verification

- 4 new modules at zero mutation survivors; the required gate covers **34**
  files across two shards.
- `publish-check` exercised live against `ghcr.io/pulseengine/varve/layers` —
  identical digest, different digest, absent id, unresolvable host, unreadable
  repository — not fixtures.
- The README's verification command is negative-controlled: appending a byte
  makes it exit 1.

### Deferred, deliberately

`REQ-REUSEBLOB-001` moves to v0.33.0. Scoping it surfaced a conflict rather than
an implementation detail: `REQ-CARRYFORWARD-001` clause 6 promises that
re-depositing an unchanged `layer.toml` fetches **no payload bytes**, but the
deposit layout contains every payload blob and is uploaded as the artifact of
record. No download means no bytes means an incomplete layout. That wants
deciding together with `REQ-ARCHIVE-002`, not settled quietly by whichever was
implemented first.

## v0.31.0 — 2026-09-02

The release that makes `varve-producer` an assembler rather than an inspector,
and then actually ships it. v0.30.0 ported the pipeline out of bash into ten
Rust modules — but every subcommand was inspection-only, the crate was
`publish = false`, and `release.yml` built `-p varve` alone. So a layers
repository had a well-tested library it could not obtain and could not run.

That, not a signing key, is what blocked REQ-LAYERREPO-001. A key matters for
signing; it is not what stops a repository running a program it does not have.
This session mis-stated that blocker twice before writing the requirement down
forced the correction.

| | before | now |
|---|---|---|
| `varve-producer` | four inspection-only subcommands | `deposit` walks a manifest end to end |
| the release | `-p varve` only | a signed, attested `varve-producer-<version>-<target>.tar.gz` per platform |
| a release with no assembler | shipped quietly | refused by a gate, per platform |
| the proof over a sums file | verified, then a digest computed from the download | the two are compared, and the proof's digest is what gets recorded |
| an asset absent from a signed list | recorded as proven | refused as outside the proof |
| an unsigned published asset | skipped with the same notice as an unbuilt one | refused |

### Added

- **`varve-producer deposit`** — plan, verify each release once, fetch what
  changed, unpack, arch-check, stage, and write the deposit spec `varve
  deposit` consumes. It still does not deposit, sign or publish: those need the
  signing key, and keeping them separate means anyone can run this and see what
  a layer would contain without holding anything secret.
- **The assembler ships through the signed release track** (`REQ-PRODUCERSHIP-001`)
  — its digests enter `SHA256SUMS.txt` before cosign signs it, and SLSA build
  provenance covers its archives. In its **own** archive: `install.sh` installs
  varve's tarball, and putting a binary that fetches over the network inside
  the archive of the tool whose "contacts no network" claim is load-bearing
  would hand every user an assembler they never asked for.

### Fixed — defects found by building it

- **A verified sums file was never compared to the bytes.** The ingest ladder
  has always printed, into every spec it accepts, *"this payload's recorded
  asset digest is transcribed from it"*. A signature over a sums file proves
  that file came from an identity; it proves nothing about the bytes in the
  staging directory until someone compares them. Every field of the resulting
  spec was individually true while the sentence they formed was false.
- **An asset absent from a signed list was treated as covered by it.** The
  proof is a signature over a *list*; being absent from that list is being
  outside the proof, however valid the signature over the list is.
- **"No build for this platform" and "nobody signed it" were the same
  notice.** The shell asked only the sums file, so an asset a release published
  but did not sign was skipped exactly like one that was never built. loom
  genuinely ships no `aarch64-apple-darwin`; an artifact built, uploaded and
  left unvouched-for is the case the whole ladder exists to catch.
- **Carry-forward could answer a darwin question with a linux record.** One
  layer carries the same tool for four platforms, and previous entries were
  keyed by payload name alone.
- **`gh attestation verify` was not bound to a repository.** Without `--repo`
  it accepts an attestation issued by *any* repository for those bytes — the
  entire binding between a payload and who built it. Found by mutation testing;
  nothing had asserted the flag was present.
- **The previous-spec reader could not read the specs this program writes.**
  It deserialised a `tools` key while `SpecOut` serialises `tool`, and serde
  ignores unknown fields — so every real spec parsed to an *empty history*,
  indistinguishable from a first run, and every payload was silently
  re-fetched. The unit test passed because its fixture was hand-written with
  the wrong key: it tested the fixture, not the program. Found by running a
  live deposit. The test now round-trips through the real writer, and the
  reader denies unknown fields so a misnamed section is an error rather than
  an empty history.
- **Rung 2 was probed even when rung 1 had settled the release.** Probing an
  attestation means downloading an asset, and every repo in the pulseengine
  realm publishes cosign sums — so this would have fetched one asset per repo
  on every run and quietly broken the promise that re-depositing an unchanged
  `layer.toml` fetches nothing.

### Changed

- `AttestationProbe` gains a fourth state, `NotProbed`, and rung 2 **fails** on
  it rather than reading it as absence. Skipping a probe is not a finding about
  a release, and an ordering error that silently continues to a weaker
  mechanism is worse than one that stops.
- `ReleaseProbe` now carries the release's published asset names alongside the
  digests a proof covers — deliberately two fields, because collapsing them is
  the bug above.
- Staging never follows symlinks out of an extraction, and refuses to guess an
  unpacker from an unknown extension.
- `varve-producer` no longer compiles for non-unix targets. The only available
  fallback was to report every file as executable, which does not weaken the
  binary-selection check so much as make it vacuous — answering "is this the
  binary?" with yes for the README.

### Known gap

- **`REQ-CARRYFORWARD-001` clause 6 is not met** ([#124](https://github.com/pulseengine/varve/issues/124)).
  The producer resolves an unchanged payload to *reuse* and skips the upstream
  download correctly — but `varve`'s deposit spec requires a `path` for every
  tool, with no way to say *"these bytes are already the registry's blob at
  this digest"*, even though clause 4 already presupposes it. So the producer
  fetches everything and says so. Reporting a saving that did not happen, or
  failing on a payload it chose to reuse, would both be worse than doing the
  work. The reuse logic stays tested and in place, unused, so closing #124 is
  a wiring change rather than a rewrite.

### Verification

- 177 unit tests plus 5 release-track tests; the mutation gate covers **15**
  producer modules at zero survivors.
- Exercised live against `pulseengine/rivet` v0.34.0, not only fixtures:
  cosign verified, the recorded digest equals both the upstream signed sums and
  the bytes held, and the staged payload is a real Mach-O arm64. Substituting
  the archive is refused with both digests named and exit 1. Both defects above
  were found this way and by no test.
- The release-track tests are negative-controlled: deleting the gate, bundling
  the producer into varve's archive, or weakening the leg-drop check each fail
  a named test.

`REQ-PRODUCERSHIP-001` is `implemented`, not `verified`. Its last clause is
discharged by a layers **repository** publishing with this binary — another
repo's run, and not ours to claim.

## v0.30.0 — 2026-09-01

The release a five-way review produced. A design concept went to a security
architect, an STPA-Sec analysis, a ceremony operator, an adopting engineer and
an independent certification assessor. **All five dissented**, and the useful
half of what they found was not about the design at all — it was live defects
in shipped code, several in the exact failure class varve exists to close.

| | before | now |
|---|---|---|
| `varve which <tool>` | two lines on stdout, so `$(…)` yields a non-path | the path on stdout, provenance on stderr |
| the signing key in CI | written to `/tmp/rolling.key` on a shared runner | reaches varve through a file descriptor, with a gate refusing the pattern |
| `install.sh` | replaced silently; never said another varve wins PATH | names what it replaced and which varve actually runs |
| `varve inspect` | layer id, no realm — and an id is unique only *within* a realm | names the realm, in text and `--json` |
| the producer pipeline | ~3.5k lines of bash | ten Rust modules, all at zero mutation survivors |

### Fixed — defects, not polish

- **`varve which` returned a value no script could use.** It printed the
  resolved path *and* the provenance to stdout, so `M=$(varve which meld)`
  produced a two-line string that is not an executable path. The code carried a
  comment claiming *"scripts that capture it keep working"* and another saying
  *"the first two lines are what scripts capture"* — a script captures all of
  them. This is what made a consumer's build script fall through to an ambient
  `meld 0.41.3` and die naming a version nobody pinned (#102): the
  mixed-toolchain failure varve exists to close, produced by the command whose
  job is closing it. The test that should have caught it asserted
  `stdout.contains(path)` *and* `stdout.contains(layer_id)`, which passes just
  as happily on two lines. (REQ-WHICHSTDOUT-001)
- **The realm's signing key was written to disk on a shared runner.**
  `docs ci` names `echo "$SECRET" > key.tmp` as the thing adopters wrongly
  invent; `docs root-ceremony` says the key must reach varve *"through a file
  descriptor, never a workspace file"*. varve's own deposit workflow wrote it
  to a predictable `/tmp` path for every layer it has ever published, and
  `release.yml` did the same for the release sums. Both now use the documented
  form, and `tools/no-key-on-disk.sh` refuses the pattern with a `--self-test`
  proving it goes red against four shapes — including the exact line this
  repository shipped. (REQ-NOKEYDISK-001)
- **The installer said it succeeded while a different varve won PATH.** It
  overwrote the destination with `mv` without saying what it replaced, and its
  reassuring *"$INSTALL_DIR is already on PATH"* is true and useless — being on
  PATH is not being *first* on it. Reproduced on a maintainer's machine:
  `~/.varve/bin/varve` at 0.25.0 from the installer, `~/.cargo/bin/varve` at
  0.29.0 from cargo, and plain `varve` resolving to the second. A bootstrap
  that leaves you running a build it did not install has not bootstrapped
  anything. (REQ-INSTALLSHADOW-001)
- **`varve inspect` never named the realm.** A layer identifier is `YYYY.MM.P`
  and is unique only *within* a realm — two realms can each publish
  `2026.08.26`, which is the world REQ-REALM2-001 built the pin qualifier for.
  The realm was available all along and printed only in the `composition`
  block, which is skipped when a layer composes nothing. A dispatch refusal now
  also names the `varve.toml` that chose the layer and the realm it selects.
  (REQ-NAMETHEREALM-001)

### Added

- **`varve-producer`** — the producer pipeline, in Rust. Ten modules, each at
  zero mutation survivors and all in the required trust-critical gate. It reads
  `layer.toml` **directly**, so the space-and-colon environment encoding that
  `layerspec` has to defend against does not exist on this path. It also lifts
  a hard limit: the shell carried exactly one raw-per-platform tool, because
  that layout lived in a variable named `WSC_VERSION`; layout is now a property
  of a tool. (REQ-PRODUCER-002)
- **Architecture verification for every payload.** Everything the producer
  verified answered *are these upstream's bytes?* Nothing answered *are they a
  working tool?* An upstream shipping an x86_64 binary inside its aarch64
  tarball produces a layer that signs, publishes and installs perfectly — the
  digest is correct, faithfully recording the wrong file — and fails on a
  consumer's machine as `cannot execute binary file`. The header is now read
  (not executed, since a deposit runs on one machine and ships four platforms).
  (REQ-PAYLOADSMOKE-001)
- **Carry-forward that skips the download, never the proof.** A release asset
  can be deleted and re-uploaded under the same tag, so reusing a digest
  because the *version string* matched would make varve blind to exactly the
  substitution it exists to catch. The ingestion proof is re-established every
  deposit; only when upstream's *current* digest matches do the bytes go
  unfetched. A disagreement stops the deposit and names both digests — a
  detection varve did not have. (REQ-CARRYFORWARD-001)
- **`unverified-reason` in the manifest**, so a release that offers no proof of
  origin carries the operator's stated reason beside the tool it excuses rather
  than in a workflow variable. Also `%R` (the release tag as written) and
  `[tool.asset-for]` (an explicit per-platform asset name), both found by
  planning a real manifest and checking every name against the live releases:
  four of twelve did not exist. (REQ-LAYERADAPT-001)

### Documentation — what this project cannot claim

- **`docs root-ceremony` prescribed a two-person rule that varve's own realm
  cannot staff.** 105 of 105 commits are by one person. A required-reviewer
  gate here produces either a self-approval — a control in name only — or a
  permanently blocked pipeline. The topic now carries a **"When you are one
  person"** section: trade prevention for detection, prefer a custody share
  held by an *institution* over a friend's desk drawer, and write down what
  happens to the realm if the operator stops.
- **The provisional rolling root has no backup at all**, and the topic now says
  so. It was generated straight into CI; its secret half exists only as a
  write-only Actions secret. It cannot be moved, cannot be recovered, and must
  not be extracted. An earlier draft called that *"write-only — nobody can read
  one back, by design"*, which is false: it is a property of the settings API,
  not of the secret. (#110)

### Known limitations

- **The producer port is partial.** The `gh` seam and the orchestrator are not
  written, so `tools/build-deposit-spec.sh` still runs the real deposits and
  the wildcard-digest defect it contains is still live. REQ-PRODUCER-002 stays
  `implemented`.
- **Two requirements cannot reach `verified`**, and the reason is a tool limit
  rather than missing evidence: REQ-NOKEYDISK-001 and REQ-INSTALLSHADOW-001 are
  verified by shell gates that each carry a negative control, and
  `rivet coverage` does not read markers from `.sh` files (rivet#870).
- **The `bytecodealliance` realm is still unpublished.** Its manifest is
  drafted and every asset verified to exist, and the tooling limits are gone —
  it is blocked on a root key, which needs the ceremony (REQ-REALM2-002).
- The published rolling root remains **provisional**: no rotation, no
  revocation, no threshold, no transparency log. That is why the qualified
  channel is not open. (REQ-CEREMONY-001, v1.0.0)

## v0.29.0 — 2026-08-25

Multi-realm distribution, and an ingestion premise I got wrong twice.

varve has always described a world of several realms — PulseEngine tools that
CHECK, bytecodealliance tools that BUILD — while every test of that world ran
against fixtures varve itself wrote. This release makes the second realm real,
moves a realm's contents out of varve's own repository, and corrects two
research claims that were wrong because I read names instead of source.

| | before | now |
|---|---|---|
| a second realm | a fixture varve wrote | `bytecodealliance/wasm-tools`, ingested by build attestation |
| upstream releases | checked when someone remembered | scanned daily, a cut proposed from the diff |
| a realm's tool list | hard-coded in varve's deposit workflow | `layer.toml` in the realm's own repository |
| a name in two realms | advice the error message could not carry out | `tools = ["bytecodealliance/wasm-tools"]`, the pin decides |

### Added

- **`varve layer-spec`** translates a realm's `layer.toml` into the environment
  the layer assembler reads, so a realm's contents live in **that realm's**
  repository and bumping `rivet` stops being a commit to the tool that signs
  the layer. It refuses far more than it accepts: the assembler's inputs are
  space-separated entries of colon-separated fields, an encoding that cannot
  carry a value containing either, and a shell does not complain — it splits or
  truncates, and the layer **signs and verifies while carrying the wrong
  bytes**. A mistyped key, a second `raw-per-platform` tool, an extension under
  a foreign owner, an unknown layout, a duplicate name, and a payload-less
  manifest are all refused rather than approximated. (REQ-LAYERADAPT-001)
- **Build attestations as a second ingestion mechanism.** A GitHub build
  attestation binds an artifact to the workflow, repository and commit that
  produced it — strictly stronger than a sums file, which only says "these
  bytes hash to this". The mechanism that vouched for each payload is recorded
  **inside the signed layer** and shown by `varve inspect`, so a consumer can
  see how each tool was ingested rather than inferring it. A release offering
  neither mechanism is refused; ingesting it anyway requires an explicit opt-in
  that signs the operator's stated reason into the layer. (REQ-INGEST-001)
- **Daily upstream scanning.** Pinned upstreams are polled at 06:17 UTC and a
  layer cut is **proposed** as a pull request — the workflow automates the toil
  and stops at the judgement, because `channel = "rolling"` is not a trust
  boundary: a rolling layer is signed by the same realm root as a qualified
  one, and signing unattended contradicts `varve docs root-ceremony`. Daily
  rather than hourly is measured, not arbitrary: over the 30 days to
  2026-08-21 the nine repos in this layer published 56 releases across 15
  distinct days, so hourly would scan 24x to learn the same thing and, on a
  burst day, rewrite one proposal up to nine times — each rewrite invalidating
  the assembly gate that had just run on it. `workflow_dispatch` covers the
  case where waiting for tomorrow is too slow. (REQ-ROLLING-001, DD-024)
- **Realm-qualified tool names in a pin** — `tools = ["bytecodealliance/wasm-tools"]`.
  The old collision advice (*"restrict the pin's `tools`"*) was not merely
  unimplemented, it was **structurally incapable**: `tools` filtered by name,
  and the collision is two realms exposing the same name. The unchosen layer
  stays installed and reachable when qualified, and exactly one shim per name
  means the **pin** decides dispatch — never install order. Realm precedence
  was rejected for that reason. (REQ-REALM2-001, #91)

### Corrected — two claims that were wrong

- **bytecodealliance publishes nothing verifiable.** Wrong. I had listed
  release *assets* and filtered for cosign/sums filenames; GitHub build
  attestations are not release assets. The correction produced a better design
  than either option originally offered, because provenance binds
  artifact → workflow → repository → commit.
- **Keyless signing removes the long-lived secret** (`DD-025`). Wrong, and
  recorded on premises drawn from module names and a `grep -c todo!`. Reading
  the source: wsc 0.10.0's airgapped verifier is a **stub that fails open**,
  `tuf.rs` performs no TUF, and the clockless fallback is diagnostic-only.
  Most decisively, the trust bundle is itself signed with a long-lived key the
  consumer must pin — so keyless **relocates** the secret rather than removing
  it. `DD-026` supersedes `DD-025`; varve keeps ed25519. Five issues filed
  upstream (sigil#256–#260).

### Fixed

- The layer assembler could only build a **pulseengine-shaped** layer, so "a
  second realm is constructible" was a claim nothing could execute. It also
  could not produce a **composing** layer at all.
- A tarball tool whose asset template matched nothing was **silently omitted**
  from the layer — this dropped the fork and the run went green. It now fails,
  naming the template.
- A tool whose repository basename disagreed with its manifest name would have
  been deposited under the **basename**: `name = "wsc"` with
  `repo = "pulseengine/sigil"` produced a payload called `sigil`, invisible to
  anyone asking for `wsc`, in a layer that deposited, signed and verified
  cleanly. Found by `cargo mutants`, not by review.

### Verification

`compose.rs` and `layerspec.rs` joined the trust-critical mutation gate, each
at **zero survivors** — `compose.rs` arrived with three (two off-by-ones in the
depth bound, one refusal branch), `layerspec.rs` with two, all killed before
promotion. A gate admitted with known survivors is not a gate. That job's
timeout moved 45 → 60 minutes: a gate that times out is indistinguishable from
one that fails.

`tools/systest/compose-realms.sh` builds both realms with the **production**
assembler, signs each under its own root, and composes them through a signed
include; its negative control rebuilds varve with the pin's choice ignored.
Three of this release's defects came from that gate rather than from review.

### Known limitations

- **`REQ-LAYERREPO-001` is not verified and moved to v0.30.0.** The adapter it
  needs shipped here, but its remaining clauses are not code: they require
  `pulseengine-layers` to publish a real layer with a key its custodian must
  provision, and varve to drop that secret only *after* that publish succeeds.
  Neither can be discharged by the party writing the code. The layers
  repository's deposit workflow **refuses to run rather than pretending**, and
  it pins varve v0.28.0 — so it cannot call `layer-spec` until this release is
  out.
- **`REQ-BUNDLEVERIFY-001` remains blocked** on sigil#257 (wsc 0.11.0
  unpublished).
- The published rolling root is still a **provisional** key: no rotation, no
  revocation, no threshold. `varve docs root-ceremony` states this in full, and
  it is why varve's qualified channel is not open. (REQ-CEREMONY-001, v1.0.0)

## v0.28.0 — 2026-08-21

The release that makes varve safe to operate. **Two exit codes changed — read
the breaking section before upgrading a pipeline.**

Not a feature release. Reading the open issues together, the sharpest were all
one defect class: **varve reporting success over a bad outcome.** A check that
cannot see the thing it checks is worse than no check, because it is believed.

| | before | now |
|---|---|---|
| `verify --all` | exit 0 over a backdoored binary in another realm | walks every partition, each against its own realm's root |
| `deposit` | destroyed signed referrers; success message identical to a clean run | refuses, names what it found, leaves the layout byte-identical |
| `status` | exit 0 while printing YANKED | exits 3 |
| `sign-status` | a typo'd `affected` id signed cleanly and fired for nobody | refused against a listing, and states which check it did NOT run |
| `install` | exit 0 on a composition `verify` rejects two hops down | transitive, and refuses before claiming success |
| `archive` | silently shipped an artifact whose `varve status` can never work | warns, naming the consequence |
| the layer pipeline | no test; exercised only against the real registry | hermetic CI gate running the production assembler |

### Breaking

- **`varve status` exits 3 when the pinned layer is YANKED** (was 0). The point
  of signing a yank is to stop a build; exiting 0 was the failure varve exists
  to prevent. A `set -e` pipeline that previously ignored a yank now fails.
  `varve exit-codes` prints the full contract.
- **`varve docs --grep` exits 4 on no match** (was 0), so it can gate too.

### Fixed — silent success

- **`varve verify --all` checked only the pinned realm's partition** while its
  `--help` promised every installed layer. A security auditor planted a
  backdoored binary in a second realm, ran it, got exit 0, and executed the
  backdoor. It now walks every partition, verifies each layer against **its
  own realm's** root, reports every failure rather than the first, names each
  by layer id and path, prints the scope it covered, and reports rather than
  skips a partition whose realm is no longer defined. (REQ-VERIFYALL-001, #84)
- **`varve deposit` into a used `--out` destroyed its referrers** — line-status,
  line-index, attestations — and exited 0 with a success message byte-identical
  to a clean run. Three of ten personas hit it independently; one by accident.
  Now refused, with the re-attach sequence in the message and the layout left
  byte-identical; `--force` overrides. The guard sits at the single layout
  writer, so `archive` inherits it. (REQ-NODESTROY-001, #82, #85)
- **A typo in an advisory's `affected` id signed cleanly and fired for nobody** —
  producer sees success, consumer sees nothing, the yank silently does not
  exist. Shape is now always checked; existence is checked against a listing,
  and `sign-status --layouts` derives one from the producer's own layouts with
  no network and no published index. Where nothing is in reach the tool states
  which check it did not perform. (REQ-ADVISORY-002, #61)
- **`varve install` exited 0 on a composition `verify` rejects.** The include
  check was direct-only, so a chain whose leaf was missing passed at depth 2 —
  while `docs verify` promises the CI gate and the install agree. Now
  transitive, and it refuses BEFORE printing success instead of after.
  (REQ-NOSILENT-001, #88)
- **`varve archive` silently omitted the baseline line-status**, handing every
  air-gapped consumer a permanently broken `varve status`. It now warns loudly,
  naming the consequence; `--allow-no-status` silences it.

### Added

- **`varve inspect`** — what is actually inside a layer: name, version, kind and
  platform per payload, DISPATCHED vs HELD, following the composition, with
  `--json`. Nothing reported this before; an audit persona chose an export
  adapter by running all four and reading which errored. (REQ-INSPECT-001, #92)
- **An exit-code contract** — `varve exit-codes [--json]`, plus `--json` on every
  `(CI)` command. The contract is *rendered from* the same enum `main()` exits
  with, and a test executes a real scenario per code, so it cannot drift.
  (REQ-CIGATE-001, #90)
- **`varve docs root-ceremony`** — air-gapped generation, custody, paper backup
  and restore, and an honest list of what varve does not do (no rotation, no
  revocation, no expiry, no transparency log). Includes the finding that
  **splitting the key file in half is not split custody**: the first 64 hex
  characters are the seed and the public half derives from them, so a
  "two-person" split of that shape has one person's worth of security.
  (REQ-CUSTODY-001, #89)
- **A hermetic gate for the layer pipeline.** The assembler was extracted from
  the workflow so the gate runs the production code rather than a copy, driven
  by recorded release metadata. It carries its own mutation and refuses to run
  if the guards it checks are reworded. (REQ-SYSTEST-002, #95)

### Known limitations, stated rather than discovered

- **`varve check-status` does not exist.** DD-023 splits advisory checking in
  two — signing stays offline, and checking a signed advisory against a LIVE
  source is a separate keyless command. Only the offline half shipped.
  Validating against a registry would let a registry that HIDES a layer block
  the yank of that layer, on the same unauthenticated listing
  REQ-INDEXAUTH-001 exists to distrust.
- **Three export adapters have no system test** — `export-bazel`,
  `export-bazel-distdir`, `export-sdk` (#99). A ratchet now refuses to let the
  list grow, and refuses to let an adapter that gains a test stay on it.
- **`select` in an `[[export]]` declaration is still consumed by nothing** (from
  v0.27.0).
- **`varve sbom` is still composition-blind**, while the export adapters and
  `inspect` follow the whole composition.
- **`[tool.source].sha256` is signed and never verified.** Now disclaimed in
  `config-reference`, `payload-kinds`, and the `export-bazel` header itself.

## v0.27.0 — 2026-08-19

Distribution beyond binaries, and the system-level exercise that keeps it
honest. **One behaviour change can turn a passing setup red — read it first.**

### Breaking

- **`varve env` now fails on a `varve.toml` it cannot parse**, instead of
  printing the shim-only environment and exiting 0. Half an environment with a
  success exit is how a declared SDK goes missing without anyone noticing. If
  you have `eval "$(varve env)"` in a shell rc, a typo in a pin now hard-fails
  that shell startup rather than silently dropping the toolchain. Outside a
  project there is still no pin at all and the shims remain the whole answer.
- **`sdk-prefix` is required on a `kind = "sdk"` payload.** An SDK's
  interpreter path is patched in place into a fixed-size field, so varve has to
  know the prefix it was built with before it can say whether a destination
  fits at all.

### Added — distributing more than binaries

- **`kind = "sdk"` + `varve export-sdk`** — a signed SDK archive is held in the
  store, unpacked and relocated on export, and the source bytes are never
  written back to. The fit check happens BEFORE decompression, so an SDK that
  cannot reach your destination is refused in milliseconds rather than after
  thousands of files. (REQ-SDK-001)
- **`[[export]]` declarations in `varve.toml`** — a project states which
  adapters it exports and to where, and `varve verify` then checks every
  declared export without being told to. Previously the set of checked exports
  lived in a CI script, so an export nobody remembered to name went stale
  silently. (REQ-EXPORTDECL-001)
- **Exports follow the composition.** `export-cargo`, `export-crates-vendor`,
  `export-bazel`, `export-bazel-distdir` and `verify --lockfile` now walk every
  included layer instead of only the pinned one — and each included layer is
  verified against **its own realm's** trust root. An export that cannot follow
  the composition says so rather than quietly omitting those payloads.
  (REQ-COMPOSEEXPORT-001, varve#79)

### Fixed

- **`export-cargo` could not build a real dependency graph.** Its index emitted
  `"deps":[]` and `"features":{}` for every crate while Cargo resolves the graph
  FROM the index, so the worst case was a build that exits 0 with crates
  compiled featureless — not even `default`. Index entries now carry the real
  deps and features read from each `.crate`. 228 of varve's own 250 index
  entries declare a dependency or a feature; under the old code every one of
  them declared neither. (REQ-CRATEIDX-001, varve#73)
- **A committed export stopped resolving on another machine.** The registry and
  vendor paths in the generated `.cargo/config.toml` were absolute, so an export
  checked into a repository pointed at the exporting machine's filesystem. They
  are relative now. (REQ-REPRO-001, varve#72)
- **`varve verify` refused a diamond as a composition cycle.** Two layers
  sharing a base is the most ordinary composition there is, and both
  `docs composition` and `docs layers` promise it is "walked once and is
  perfectly legal" — but verify guarded its walk with an insert-only set, so
  the shared base was reported as a cycle and the gate CI runs went red on a
  store `install`, `run`, `which` and every export handled correctly. The same
  wrong structure also measured *layers visited* rather than *depth reached*,
  so a root composing ten siblings was refused as "more than 8 layers deep".
  Found by a ten-persona docs audit driving the real binary.
- **An SDK symlink could escape the export.** A target that was absolute,
  started with the SDK's own build prefix, and then climbed out with `..` was
  re-pointed into place and counted as relocated, exit 0. varve does not write
  through such a link, so the blast radius was bounded — but "a relocated SDK
  is self-contained" was not true. Found by clean-room review.
- **A per-platform payload could not be exported.** `install` lays down only
  the host's payloads, but the export path walked EVERY platform's manifest
  entry and resolved each to the one on-disk file — the payload path is
  `payloads/<name>/<version>` and carries no platform — then compared the
  host's bytes against a foreign platform's signed digest. It reported
  tampering for a payload that had simply been built for another machine.
  Latent for every per-platform non-tool payload; found by depositing spar's
  per-platform `.vsix` set into the official layer.
- **A cause printed twice.** Every error variant that interpolated its
  `{source}` while also declaring `#[source]` printed the underlying error once
  per formatter layer, glued by a stray `: `. varve#7 fixed this for one
  variant in v0.25.0 and left eight siblings; a missing field in `varve.toml`
  cost eleven lines of output and now costs six. These are the errors a
  newcomer hits first.

### Verification

- **varve now builds varve from a varve layer, offline** — its own 250-package
  `Cargo.lock` deposited as `crate` payloads, installed, verified, exported, and
  built in an empty `CARGO_HOME`, through **both** Cargo adapters, each with a
  negative control that must fail. The gate reproduced varve#73 on first
  contact. (REQ-SYSTEST-001, varve#74)
- **The OCI round trip runs against a real registry** — a sha256-pinned zot,
  pushed with `oras` exactly as `varve docs deploy` documents, then installed
  from `oci+http://` into a fresh core. (varve#62)
- **Trusted publishing is mandatory** for `varve` and `varve-core` on crates.io.
  There is no token path left.

### Known limitations, stated rather than discovered

- **`select` in an `[[export]]` declaration is parsed and validated but consumed
  by nothing.** It restricts no payload today. The requirement clause stays
  `approved` rather than `implemented` to say so.
- **`varve sbom` is composition-blind** — it describes the pinned layer only,
  while the export adapters now follow the whole composition. An SBOM for a
  composed toolchain is therefore incomplete.
- **`varve deposit` into an `--out` that already carries referrers destroys
  them** — line-status, line-index and attestations — with exit 0 and a success
  message identical to a clean run. Guarded by no code today (varve#82,
  varve#85).
- **The byte-identical export gate cannot catch a second-granularity
  timestamp**: two exports in one test land in the same second, so a clock
  injected into an adapter survives it. The gate is real but samples rather
  than proves (varve#93).
- **`verify --all` checks only the pinned realm's partition**, though its
  `--help` says "every installed layer". A tampered layer in a second realm can
  pass it (varve#84).
- **`[tool.source].sha256` is signed but never verified**, and `export-bazel`
  emits it as the checksum Bazel will enforce under a header saying the digests
  were transcribed from the signed manifest (varve#89).

## v0.26.0 — 2026-08-19

Trust hardening, a way to obtain varve at all, and payloads that scale.
**Two behaviour changes can turn a passing CI red — read those first.**

### Breaking

- **`varve verify` now fails when PATH would run a different binary than the
  pin dispatches.** `which` printed the store path, `verify` called the layer
  perfect — it was — and the shell ran something else. Any machine with a
  distro- or cargo-installed copy of a pinned tool earlier on PATH will now go
  red. Fix: `varve shim install` and put the shim directory first, or remove the
  earlier entry. The error says both. (varve#66)
- **`varve verify` now fails when the pin resolves below its line's
  anti-rollback high-water mark.** verify was documented as "the install-time
  verdict, repeated" and did not repeat this one, so a downgraded pin passed the
  gate CI runs. (varve#76)

### Fixed — silent corruption

- **`varve archive` wrote the wrong bytes under the right digests for any
  multi-platform layer**, including varve's own. Measured on `2026.08.2`: 37
  blobs, 26 not matching their digest filename. Tool names repeat across
  platforms while install lays down only the host's, so one host binary was
  written under four platforms' digests — exit 0, "artifact of record". Now
  platform-filtered, every blob digest-checked before any write, and the command
  says what it carried and what it omitted. (varve#80)
- **`varve archive` dropped the attached line-status**, so an air-gapped
  consumer — the one the baseline advisory exists for — had a permanently broken
  `varve status`. (varve#77)
- **A layer could not hold two versions of one crate.** deposit keyed identity
  on (name, platform), ignoring version, so varve could not express its own
  dependency graph. Identity now follows dispatchability. (varve#69)

### Added

- **`install.sh`**, a signed release asset that verifies before extracting, and
  a crates.io publish workflow. Previously the README's Getting started began at
  step 3 and there was no documented way to obtain varve. (REQ-BOOTSTRAP-001)
- **The realm's signed line index** — an unauthenticated `/tags/list` let a
  compromised or stale host hide a layer while everything it served still
  verified. With `varve sign-index` / `attach-index` on the producer side.
  (REQ-INDEXAUTH-001)
- **Attestations travel** with the layer through install, archive, an offline
  install and registry referrers. (REQ-ATTEST-002)
- **Spec-compliant registry support** — challenge-based token discovery instead
  of a guessed URL, credentials from config and env (never by executing a
  helper), paginated tags, both manifest media types. (REQ-REGISTRY-002)
- **`kind = "vsix"` + `varve export-vsix`** — pinned, verified VS Code
  extensions. (REQ-VSIX-001)
- **`varve docs artifacts`**, and corrections to twelve false statements the
  ten-persona audit found in the embedded docs. (varve#78)

### Known limitations, stated rather than discovered

- **`export-cargo` cannot build a real dependency graph.** Its index emits
  `"deps":[]` and `"features":{}`, and Cargo resolves from the index. **Use
  `export-crates-vendor`**, which is proven by an offline build of varve itself
  from 250 of its own crates. (varve#73)
- **Exports do not follow composition** — a composed layer's crates and
  extensions are silently omitted. (varve#79)
- `sdk`, `wit` and `zephyr-module` are declarable and verifiable, not yet
  distributable. (varve#67)
- `cargo install varve` works only once this release reaches crates.io.

## v0.25.0 — 2026-08-14

The documentation release. Two ten-persona audits reached the same verdict:
varve documented its CONCEPTS and its COMMANDS, and neither its FILES nor its
TASKS — 10 of 10 personas reverse-engineered at least one file format by
feeding bogus input to serde, and several said the parse errors were the best
documentation in the product.

- Six new topics — `getting-started`, `config-reference`, `environment`,
  `own-realm`, `composition`, `threat-model` — each with copy-pasteable
  examples rather than prose, plus `recovery` (repair, deliberate rollback and
  its cost, removal, re-keying, reset). `manifest-version` was required and
  appeared in no topic; `kind = "crate"` — how a crate is deposited — was
  documented nowhere, which made three of four export adapters unexercisable
  outside the project
- `concept-payload-kinds.md` claimed "the kind selects which export adapter
  applies", false in both directions; replaced with a consumer-to-adapter table
- **REQ-LAYOUT-001**: the emitted `index.json` now carries
  `org.opencontainers.image.ref.name`, so `oras cp --from-oci-layout
  ./layout:<layer>` resolves. Purely additive — verified byte-identical blob
  trees and layer digests
- The docs gate now checks what the docs must TEACH: workflow topics must
  exist, act-on topics must carry a **non-empty** fence, every fenced block is
  parsed with the SHIPPING parser, and every `varve <sub>` in a shell block is
  checked against the real subcommand list
- Persona audit: 0 of 9 blocked, from 5/10 two releases ago

Fixed in review, and worth naming: a **fabricated trust root** was shipped in
`getting-started` labelled as the published `rolling.pub`. A user copying it
got "No valid signatures". The earlier elided form had been "fixed" by padding
the placeholder until the parser accepted it — a shape check certifying a false
fact. The published key is now compared against `trust-roots/rolling.pub`.

## v0.14.0 – v0.24.0

Not written up here at the time. Each release's substance is in its git tag,
its release notes, and its rivet requirements (`rivet release status <ver>`);
this file went eleven releases stale before the v0.25.0 review caught it.

## v0.13.1 — 2026-08-08

Cold-start onboarding (REQ-ONBOARD-001) — fixes pulseengine/varve#34,
found by an external consumer cold-starting from the tarball.

- The trust root (`rolling.pub`) and a canonical `varve-realms.toml` now
  ship as **release assets**, and the README has a **Getting started**
  section — a consumer with only the binary can reach a verified install
- The no-trust-root error now names the **zero-config realm path** (the
  stronger mechanism) and where the key is published, instead of steering
  to a bare `VARVE_TRUST_ROOT` with nowhere to get the key
- `varve install` **auto-caches** a line-status carried in the installed
  layout, so `varve status` works with no `--from-file` step; the status
  error describes the real path. Registry-side line-status distribution is
  tracked as REQ-STATUS-DIST-001 (v0.14.0)

## v0.13.0 — 2026-08-08

Adversarial inputs (REQ-FUZZ-001 + REQ-PROP-001 + REQ-MATRIX-001 verified).

- **Fuzzing**: five cargo-fuzz targets on the untrusted-input parsers
  (layer-id grammar, layer-manifest JSON, DSSE envelope, varve.toml,
  varve-realms.toml); PR smoke + nightly campaign (`fuzz.yml`). It earned
  its keep on the first run — found a real canonicalization bug: the
  layer-id grammar accepted leading-zero patches (`2026.07.052` parsed to
  patch 52 but Displayed as `2026.07.52` — two pin strings for one
  identity). Fixed, regression-seeded, re-fuzzed clean past 1.6M runs
- **Property tests**: proptest laws across the whole input space — layer-id
  round-trip, rollback verdict monotonicity (accept iff counter >= mark),
  advance-never-lowers, platform-match totality + wasm universality
- **Matrix**: CI now tests linux AND macos (was ubuntu-only while shipping
  4 platforms), pins an MSRV (1.89) build, and publishes cargo-llvm-cov
  coverage as advisory evidence
- Kani proofs of the same invariants split to REQ-KANI-001 (v1.0, the
  scry advisory→required pattern) — not claimed here

## v0.12.1 — 2026-08-08

Audit hardening. Independent ASPICE/ISO-26262 and cybersecurity audits
(2026-08-08) found honesty, potency, and one fail-open defect; fixed here.

- **F2 fail-open fixed (security)**: a signed manifest with a malformed
  `issued-at` parsed fine and silently disabled the staleness warning
  (voiding SH-002). issued-at is now validated as a real RFC 3339 date at
  parse — malformed is refused; `epoch_days` rejects impossible dates
  (Feb 31 no longer accepted). One shared validator for producer + verdict
- **Potency fixed**: the cargo-mutants trust-critical gate and strict
  policy are now REQUIRED merge checks — REQ-MUTATE-001's "verified" status
  finally matches enforcement (the audit found it bypassable)
- **Honesty fixed**: README no longer says "Nothing is implemented yet"
  (false against 13 releases); claim-check now covers the status banner
- **SECURITY.md** added — disclosure policy + the invariants a report
  should target + the current provisional-trust limitations (the DM
  practice the audit scored near zero, and varve's own criticalup critique)
- **Two unmodeled hazards named**: SH-005 (root-key compromise — single
  online key, no rotation/revocation/threshold) + SH-006 (deposit-pipeline
  compromise), with SC-005/SC-006; both discharged at the v1.0 ceremony
- **Supply-chain**: Cargo.lock now tracked, releases build `--locked`;
  cargo-deny in CI (advisories/licenses/sources); `cross` pinned to a tag;
  ci.yml + release.yml actions SHA-pinned; the rivet cosign identity
  regexp anchored (`^https://…/rivet/`, was matching `rivet-evil`)

## v0.12.0 — 2026-08-08

Close the graph, make claims mechanical (REQ-VGATE-001 + REQ-MUTATE-001
+ REQ-CLAIM-001 verified) — the 2026-08-08 audit's findings, fixed.

- The requirement→test graph is CLOSED: verification artifacts with
  `verifies` links for all 21 requirements, each naming its concrete
  tests; `rivet check verification-evidence` (76 named steps, all
  audited against sources) gates CI so renamed/deleted tests go red
- Mutation testing is a GATE: cargo-mutants per-PR over the six
  trust-critical modules (rollback, layer, platform, verify, pin,
  realm) with zero survivors required, nightly full-workspace advisory
  (org template). The first run proved the audit right: 33 surviving
  mutants found and killed — including the entire civil-date
  arithmetic of the staleness check and wrong-length-but-pure-hex
  key/digest acceptance in pin and realm parsing
- Claim-check: claims.yaml binds seven load-bearing doc claims to
  named tests/files/workflow steps; tools/claim-check.py gates CI
- Rivet debt paid: eight missing design decisions (DD-010..017)
  authored with their real rationale, schema-enum and id fixes —
  `rivet validate` reached zero warnings for the first time
- varve#7 fixed: pin errors no longer print their cause twice

## v0.11.0 — 2026-08-08

Portable wasm entries + layer runners (REQ-RUNNER-001 verified).

- Entries whose platform is a wasm32 target are PORTABLE — they ride to
  every host with zero per-platform gaps
- A wasm entry may carry, inside the signed payload, a runner contract:
  `[tool.runner]` in the deposit spec — the layer tool that executes it,
  prefix args, and an optional per-user-argument flag (kilnd's
  --wasi-arg shape). `varve run` and the shims dispatch through the
  runner FROM THE SAME VERIFIED LAYER, never from PATH; a missing
  runner fails closed (mutation-checked e2e)
- First real payload: scry via kilnd, pending the meld↔kilnd
  entry-point contract (kiln#480; scry#118 asks for a pre-fused core
  artifact) — a one-line roster addition once resolved

## v0.10.0 — 2026-08-08

Realms (REQ-REALM-001 verified): the pin names its trust universe;
parallel toolchain universes coexist without cross-talk.

- `realm = "name"` in varve.toml + a committed `varve-realms.toml`
  (walk-up discovered, so trust travels with the code) defining each
  realm's registry and trust root (inline hex or a relative key file)
- A named realm is AUTHORITATIVE: its trust root applies (the ambient
  environment cannot substitute one) and `varve install` defaults to
  its registry — a realm project needs no --from and no env vars
- All per-realm state (core, high-water marks, status cache) lives
  under `$VARVE_ROOT/realms/<trust-root-fingerprint>/`: two realms
  with identical layer names and counters are isolated by construction,
  and cross-acceptance is cryptographically impossible (tested: one
  shim, two projects, two universes; acme's layer refuses to install
  into a pulseengine project)
- Realmless pins keep the existing layout and env-based trust root

## v0.9.0 — 2026-08-07

Bazel interop groundwork (REQ-BAZEL-001 verified): Bazel uses varve,
never reimplements it.

- Deposits record source provenance INSIDE the signed payload — upstream
  repo, release, asset name, and the sha256 of the asset AS DOWNLOADED
  (the bytes Bazel hashes) — via `[[tool]] [tool.source]` in the new
  deposit spec file (`varve deposit --spec deposit.toml`)
- `varve export-bazel --layer <id> --out <dir>`: compiles
  rules_wasm_component-shaped checksum registries from a verified
  installed layer (trust root required, re-verified before export;
  platform keys mapped to the rules vocabulary; tools without
  provenance skipped loudly). Every hash Bazel enforces becomes a
  transcription from the signed, counter-protected manifest instead of
  trust-on-first-use — the fallback path for consumers without varve;
  the primary integration (a varve module extension so one pin governs
  terminal AND Bazel) lands in rules_wasm_component

## v0.8.0 — 2026-08-07

Updating the updater (REQ-UPDATE-001 verified): explicit, verified,
fail-closed — never automatic, never phoning home.

- `varve self-update [--check] [--to PATH]`: check the latest release,
  download the host platform's archive + its varve-native signed sums,
  verify with the RUNNING binary against the pinned trust root
  (old-verifies-new, the TUF-rotation shape), replace atomically,
  report old → new. Unsigned releases, impostor signatures, and
  unparseable versions all refuse; a refused update leaves the current
  binary untouched (tested, mutation-checked)
- No passive network calls: varve makes no request the user did not
  explicitly command; `--check` is the staleness answer
- Release sums are now signed with the PROVISIONAL rolling root
  (labeled in the workflow) until the ceremony provisions the
  qualified root; the ceremony release will be dual-signed so the
  old-verifies-new chain migrates without a flag day
- `VARVE_UPDATE_API` overrides the release endpoint (mirrors,
  air-gapped relays) — availability only, never acceptance

## v0.7.0 — 2026-08-07

Environment integration (REQ-ENV-001 verified): varve sets up its own
environment; users source it, never hand-edit PATH.

- `varve env [--shell sh|fish]`: idempotent shell code putting the shim
  directory on PATH — `eval "$(varve env)"`; double evaluation cannot
  stack duplicate entries (tested)
- `varve shim install` now writes a sourceable `$VARVE_ROOT/env`
  (rustup-style) and prints the one-liner instead of a hand-edit
  instruction
- `varve completions <shell>`: zsh/bash/fish (and friends) completion
  scripts via clap_complete

## v0.6.1 — 2026-08-07

Patch: registry pulls of real-sized tool binaries.

- The transport read limit rejected blobs over 10 MiB (ureq default) —
  caught on the first real GHCR pull of layer 2026.08.0, whose tools are
  tens of MB. Raised to an 8 GiB sanity bound; the signed digests remain
  the actual acceptance criterion. Regression-tested with a 12 MB blob
  through the in-process registry double

## v0.6.0 — 2026-08-07

The adoption arc: shims, the platform dimension, and the public registry
(REQ-SHIM-001 + REQ-PLATFORM-001 + REQ-REGISTRY-001 verified).

- `varve shim install`: thin dispatchers in `$VARVE_ROOT/shims` that
  re-resolve the pin from the invocation's working directory and exec with
  the provenance environment — switching toolchains is `cd`, proven by a
  test running the same shim from two projects pinning different layers;
  a pinless directory fails closed
- Platform dimension: deposit stamps a target triple per entry
  (`NAME@VERSION@PLATFORM=PATH`); install and verify select host-matching
  entries only (foreign blobs are never even fetched); a fully-stamped
  layer with nothing for the host fails closed; unstamped entries remain
  platform-independent, so existing layers keep working
- Registry source: anonymous OCI-distribution pull (`install --from
  oci://ghcr.io/...`) — token dance, artifact manifest by tag, blobs by
  digest with transport-level digest fail-fast. Tags are discovery only;
  the kill-criterion now spans registry, archive, and directory transports
  (identical accept AND reject verdicts, tested against an in-process
  registry double over real TCP). Publishing stays CI-side with standard
  tooling, outside the client trust path

## v0.5.0 — 2026-08-07

Known-problems evidence, self-verification, and the closed provenance
contract (REQ-KP-001 + REQ-SELF-001 + REQ-PROV-001 verified, DD-008 +
DD-009 accepted — the full v0.1..v0.5 plan is now delivered).

- Provenance closed end-to-end: sigil#221 merged and released as wsc 0.10.0;
  wsc-attestation ToolInfo now carries `toolchain` +
  `toolchain_manifest_digest`, populated from the environment `varve run`
  exports. An integration test pins both halves to the same contract
  (mutation-checked: renaming a variable on either side goes red)
- varve-core's wsc dependency bumped 0.9.0 → 0.10.0

- Line-status documents (DD-008): per-line signed advisories — known
  problems in the Ferrocene shape (workaround/detection/mitigation/affected),
  support window, yank markers — DSSE envelopes under their own payload type
  with their own monotonic counter; attachable to an existing oci-layout
  WITHOUT touching any layer blob or digest (tested byte-for-byte); cached
  per line; a stale advisory cannot replace a newer one
- `varve status [--from-file]`: "layer 2026.07.0: YANKED …, supported until …,
  N known problems, M with workarounds" — offline, from the verified cache
- `varve sign-status` (CI): validates through the typed schema before signing
- Self-verification (DD-009): releases gain `SHA256SUMS.txt.dsse.json`
  signed with the varve root; `varve self-verify --archive --envelope`
  checks a downloaded release offline against the pinned root, failing
  closed (absent envelope, tampered file, impostor key, wrong payload type
  all refused). `varve sign-sums` is the producing half — the same code the
  verifier tests against. Release workflow signs when the root ceremony
  provisions VARVE_ROOT_KEY (v1.0 gate); until then the asset is visibly
  absent, never silently skipped

## v0.4.0 — 2026-08-07

Deposit and dispatch (`rivet release status v0.4.0`: cuttable —
REQ-DEPOSIT-001 verified, DD-007 accepted).

- `varve deposit` (CI): assemble the layer manifest from per-tool binaries,
  embed line/counter/issued-at in the signed payload, sign into a DSSE
  envelope, and write the same OCI image layout `archive` produces — a fresh
  deposit and an archived core are byte-compatible, and deposits install
  through the one verified pipeline. Deterministic: identical specs yield
  identical digests. Empty or duplicate tool lists refused
- `varve run [--varve LAYER] -- <tool> …`: exec the pinned layer's tool with
  the layer identity in the environment (`VARVE_LAYER`,
  `VARVE_LAYER_MANIFEST_DIGEST`) — the dispatch half of the provenance
  contract; exit codes propagate; `--varve` is a one-off that never touches
  the checked-in pin
- Upstream: pulseengine/sigil#221 adds `toolchain` +
  `toolchain_manifest_digest` to wsc-attestation ToolInfo and populates them
  from the varve dispatch environment (implements sigil#217)
- Scope move (logged): REQ-PROV-001 → v0.5.0; its varve half (dispatch env)
  ships here, the attestation half rides sigil#221

## v0.3.0 — 2026-08-07

The offline core (REQ-OFFLINE-001 verified; `rivet release status v0.3.0`:
cuttable).

- `varve archive <layer> <dest>` exports an installed layer as a standard
  directory-shaped OCI image layout (`oci-layout`, `index.json`,
  `blobs/sha256/<hex>`), with the DSSE signature envelope carried as a blob
  and referenced from the index (`…varve.signature.v1+json`, signs-digest
  annotation) — the artifact of record travels with its evidence
- Export refuses a layer whose envelope was not retained: an unsigned
  archive is not an artifact of record
- `varve install --from` auto-detects oci-layout archives; installing from
  an archive runs the same pipeline against the same trust root — the
  archive path cannot relax acceptance (tested), and a reinstalled layer
  re-verifies offline
- Falsification: a layer that cannot be reconstructed and re-verified from
  its archive alone, with no registry and no network, fails these tests

## v0.2.0 — 2026-08-07

Verified install and anti-rollback. `rivet release status v0.2.0`: cuttable
(REQ-VERIFY-001 + REQ-ROLLBACK-001 verified, DD-003 + DD-005 accepted).

- Layer manifests travel as DSSE envelopes signed with the PulseEngine root
  ed25519 key (sigil's `wsc` library); acceptance authenticates payload AND
  payload type. Only the verified payload reaches disk — the envelope is
  retained beside it for offline re-verification
- `LayerSource` trait (DD-003): access is pluggable (`DirSource` archive,
  in-memory double), acceptance is not — the kill-criterion test runs the
  same bytes through two transports and asserts identical verdicts, and a
  tampering source is caught by the signed digests
- Anti-rollback (DD-005): monotonic per-line counters + issued-at inside the
  signed manifest; persisted per-line high-water marks; a lower counter is
  refused at install; corrupt state refuses rather than resets; failed
  installs never advance the mark; staleness surfaced as a warning
- `varve install --from <archive>` (fetch → verify signature → cross-check
  pin → anti-rollback → verify blob digests → lay down → advance mark) and
  `varve verify [--all]` (repeat the install-time verdict offline)
- Trust root via `VARVE_TRUST_ROOT` (hex ed25519 public key); no built-in
  default, no acceptance without it
- Falsification: bytes not signed by the trust root, or a counter below the
  line's high-water mark, CANNOT reach the core through any source
- Friction filed upstream: sigil#218 (dsse dependency weight), sigil#219
  (airgapped keyless verifier is a stub), sigil#220 (crates.io publish stale
  at 0.9.0); scope note: the OCI-registry source lands with deposit (v0.4)

## v0.1.0 — 2026-08-07

Local resolution and the core, fail-closed. First implemented release; the
v0.1.0 scope in rivet is fully `verified`/`accepted` (`rivet release status
v0.1.0`).

- `varve-core`: three-part layer identifiers (`YYYY.MM.P`, DD-004 grammar,
  two-part rejected with corrective guidance), strict `varve.toml` pin parsing
  (unknown keys/channels, malformed digests, empty tools all hard errors),
  walk-up pin discovery, content-addressed core store (`core/sha256-…/`),
  pure fail-closed resolution — no PATH fallback, no partial layers, digest
  wins over name, ambiguity refuses
- `varve` CLI: `which` (resolved binary + layer + digest), `list`
- 37 tests, each carrying a `// rivet: verifies REQ-…` marker; resolution and
  listing proven read-only against the core (REQ-SCOPE-001)
- Falsification: a pin whose layer is absent, partial, ambiguous, or
  digest-mismatched CANNOT resolve — the error type has no fallback variant

## Unreleased

Design decisions closed and the release plan landed in rivet. Still design
only — nothing is implemented.

- Decided (DD-004): layer identifiers are three-part from day one
  (`YYYY.MM.P`); patches stay inside a frozen line and carry a signed
  qualification-delta attestation (the DO-330 mechanism)
- Decided (DD-005): anti-rollback via monotonic per-line release counters +
  issued-at inside the signed layer metadata (SUIT/Uptane pattern); tuf-on-ci
  recorded as the upgrade path
- Research evidence captured as rivet artifacts: criticalup source-level
  analysis (CA-CRITICALUP) and SUIT/Uptane/TUF/DO-330 references (AR-*)
- STPA-Sec seed for the distribution attack surface: 2 security losses,
  4 hazards (rollback, freeze, source-influences-acceptance, mixed toolchain),
  4 constraints, each satisfied by a requirement
- Release plan (`rivet release status vX.Y.Z`): v0.1.0 local resolution +
  core, v0.2.0 verified install + anti-rollback, v0.3.0 offline archive,
  v0.4.0 deposit + provenance, v0.5.0 known-problems/support-window/yank
  metadata + self-verification
- New requirements: REQ-DEPOSIT-001 (v0.4.0), REQ-KP-001 and REQ-SELF-001
  (v0.5.0 — the criticalup gaps worth owning)
- rivet schemas wired: stpa, stpa-sec, aspice, supply-chain, research

### Bootstrap

- README: problem statement, scope and explicit non-goals
- `docs/manifest-format.md`: the two manifests (the pin, and the signed layer index)
- rivet project seeded with the invariants and the decisions taken so far
- workspace skeleton: `varve` (CLI) + `varve-core` (library)
