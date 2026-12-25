# varve status [--from-file <env>]

Reports the support window, yank state, and known problems for the pinned layer's line, from the newest verified line-status document (cached at install, or ingested with --from-file).

**It covers the pinned layer of one project, and only what the document on this machine says.** It does NOT check whether several projects use identical tools; that is `varve compare-toolchains`, which in turn does not look at withdrawn layers or known problems. `status` does not ask the registry: a layer withdrawn after the date it names is not shown as withdrawn.

Each known problem of the pinned layer is listed, most severe first, with what the realm wrote about it:

```text
  known problems found: 1, 1 with workarounds (data on this machine from 2026-08-14T00:00:00Z)
    [high] VARVE-2026-0003: synth mis-fuses nested match arms
        condition: Affected only if the crate matches on a nested enum.
        workaround: build that crate with -C opt-level=1
```

With none it says `known problems: none found in the data on this machine from <date>`: a problem reported after that date is not in it. Without a usable document the answer is `unknown`, with exit 1. varve cannot test the condition: whether it applies to your input is for you to decide. A severity varve does not know is listed first. Known problems do not change the exit code. `--json` carries the list as `problems`, with the document's line breaks, beside the count in `known_problems` and the date in `status_issued_at`. A layer that includes other layers reports only its own line's document, so a problem of an included layer is shown only if the including realm states it too. Up to v0.48.5, `status` printed only the count.

It also lists the active shim passthroughs (REQ-PASSTHROUGH-001): the tools your user-level configuration lets a shim run from PATH, the binary each would run, and any problem that keeps the configuration from taking effect. With no such configuration it prints nothing extra; `--json` always carries an `ambient_tools` object (`allowed`, `source`, `problem`, `active`). See `varve docs shim`.

For a MIXED toolchain — a pin with `[toolchain.override.<tool>]` (REQ-OVERRIDE-001) — the first line reads `MIXED toolchain <layer>+mixed: …` and each override is listed with its layer and digest; the line-status shown is the pinned layer's and does not cover the override layers. **Limit in v0.48.0:** a yank or end of support of an override layer's line is not reported, and `status` exits on the pinned layer's verdict alone, so a yanked override layer still exits 0 (varve#381). `--json` always carries `state` (`pinned` or `mixed`), `identity` (`<layer>` or `<layer>+mixed`) and `overrides` (`tool`, `layer`, `digest`).
