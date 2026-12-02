# varve verify [--all] [--export DIR]... [--timing]

Re-checks the pinned layer offline — or every installed layer with `--all`.

## What it checks

- The retained DSSE envelope verifies against the pinned trust root, and the signed payload is byte-identical to the stored `layer.json`.
- Every manifest entry **for the platform the layer was installed for** is present and hashes to its signed digest. That is the platform `varve install` recorded, `--platform` included; a layer installed before v0.40.0 has no record and is checked for this host (varve#189, #418).
- Every other payload file on disk at a path the manifest names is one of the layer's signed builds for that path. The install record is unsigned local state: it chooses which entries are expected, and never excuses bytes that are present (#419).
- Each composed layer, recursively, against its own realm's root.
- The pin does not resolve **below its line's high-water mark** — the anti-rollback verdict `install` applies, now applied here too (varve#76), so the CI gate and the install agree.
- **Every export the pin declares**, without being told to (REQ-EXPORTDECL-001). See below.
- No binary earlier on `PATH` shadows a pinned tool (REQ-SHADOW-001) — unless the pin declared that it would.
- For a MIXED toolchain (`[toolchain.override.<tool>]`, REQ-OVERRIDE-001): each override's layer, signature and payloads, and its line's anti-rollback mark; a declared or `--export` directory must have been stamped with the SAME overrides. The last line is `MIXED: verified toolchain <layer>+mixed — …`; under `--all`, `MIXED: this project's toolchain is <layer>+mixed — …`. A carried attestation signed under a mix is reported with that mix, and as NOT matching this project's toolchain when the overrides differ (a pure statement in a mixed project included).

It also RECORDS, and does not fail on, whether the session allowed ambient tools (REQ-PASSTHROUGH-001): when your user-level configuration lets shims run PATH binaries for tools the layer does not carry, verify prints the allowed tools, and for each stamped export it reads it prints what the producing session allowed. The layer is verified; the binaries a passthrough would run are not. See `varve docs shim`.

## What it does not check

- **Other platforms' absence.** Entries for a platform the layer was not installed for need not be present, and there is no `--platform` option on `verify`. A three-entry layer installed on macOS with one Linux entry reports `2 tool(s) match` and exits 0. A layer installed with `--platform` for another machine verifies here, but `varve run`, the shims and `varve-serve context` refuse to dispatch from it (#419).
- **Files the manifest does not name.** A binary planted in an installed layer's `bin/` passes verify untouched — and is dispatched. See `varve docs threat-model`.
- **Yank, support window, `issued-at`.** A yanked layer verifies clean; `varve status` is where withdrawal lives. `issued-at` is never evaluated at all.

`--all` widens the *set of layers*, not the set of checks: the platform and unnamed-file limits above still hold for each one.

## Declared exports

An `[[export]]` entry in `varve.toml` is checked on **every** `verify`, with no flag:

```toml
manifest-version = 1

[toolchain]
channel = "qualified"
layer   = "2026.08.0"

[[export]]
kind = "crates-vendor"
out  = "third_party/rust"
```

```sh
varve verify
# declared export /w/third_party/rust (crates-vendor) — fresh: bound to the layer the pin resolves
```

Anything but *fresh* **fails**, including a declared directory that is not there at all:

```sh
rm -rf third_party/rust
varve verify
# error: 1 declared export(s) in /w/varve.toml are not current (REQ-EXPORTDECL-001):
#   /w/third_party/rust (crates-vendor) — MISSING: varve.toml declares this export and
#   there is no .varve-export.json in it. Generate it with
#   `varve export-crates-vendor --out third_party/rust`.
```

"I forgot to generate it" and "it is stale" are the same severity to anyone relying on the export, so they are the same verdict. A directory stamped by a *different* adapter fails too: freshness there says nothing, because the declared export was never produced.

`--export DIR` (repeatable) also checks a committed export directory against the current pin: the `.varve-export.json` stamp written by `varve export-*` must name the layer the pin resolves to. If the pin has moved on, the export is stale and verify **fails** (non-zero exit); an absent or malformed stamp is likewise a failure. Run it in CI so a stale vendored tree cannot silently keep serving the old crates (REQ-EXPORT-SYNC-001).

The stamp also records the exported **tree**: a sorted `path -> sha256` list over every file except the stamp, and one digest over that list. Both `--export` and a declared export re-hash the directory, so a file edited, deleted or added after the export **fails** (exit 1) and names the first differing path as `modified`, `missing` or `unexpected extra file`. A symlink is recorded by its target and never followed; a fifo, socket or device node makes the export unstampable. A stamp written before content digests existed is **unverifiable** and also fails: re-run the export to get one. Empty directories are not tracked (REQ-EXPORTDECL-001, varve#288).

`--lockfile FILE` also checks a project's Cargo lockfile against the pinned layer's `crate` entries. A package the layer pins must resolve to the same version, and to the same bytes when both record a checksum; a disagreement fails verify. Packages the layer does not pin are ignored — the layer never claimed to cover every dependency.

The boundary is deliberate: varve cannot intercept a Cargo build and cannot guarantee the compiler used the bytes it pins. Provenance for a dependency compiled *into* your artifact is by **asserted agreement** — the lockfile and the layer must say the same thing, mechanically — not by dispatch (REQ-LOCKPIN-001).

## `--timing` — where the time went

```sh
varve verify --timing
# timing 2026.09.4: 13 payload(s), 2048.0 MiB — read 0.612 s (3.27 GiB/s),
#   hash 0.951 s (2.10 GiB/s), signature 0.000 s, manifest 0.001 s;
#   verify does not decompress
```

Printed on **stderr**, always, and it changes nothing about what is checked:
every payload is still digested in full, the verdict and the exit code are the
same, and stdout is untouched so anything parsing verify keeps working
(REQ-VERIFYSTREAM-001 clause 3).

It exists because "verify is slow" was answered once with a plan to parallelise
the hash, and the arithmetic said the hash could not be the cost. The stages are
now attributed on the real path, so the next change is chosen from a
measurement.

There is no decompress line. A payload is hashed exactly as its producer signed
it — that is what makes the digest re-derivable — so an archive is never
decompressed here, and printing `decompress 0.000 s` would imply a stage that
had been measured and found free.

Read time is where a cold cache shows up: the same layer verified twice in a row
reports a much faster read the second time, because the first run left the pages
in memory. A measurement that matters — is the disk the wall, or the hash? — has
to say which of the two it was.
