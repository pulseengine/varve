# varve record-toolchain --project <name> --tool <name>[=<path>]… --out <file>

Writes down which binary a build finds for each tool at the moment this command runs. Run it in the job that runs the tools, in the same folder, after its PATH is set up and directly before the tools: it does not see what changes afterwards. Then `varve compare-toolchains` compares the records of several projects.

```sh
varve record-toolchain --project jess --tool loom --tool meld --tool synth --out toolchain.json
```

For each tool it takes the file the bare name reaches through PATH. A varve shim (a link to a file named `varve`) leads to the pinned layer's binary, and so does a name that is not on PATH at all, because only `varve run` can reach it. A wrapper script around a tool is not recognised: it is recorded as what it is, a file no layer signed. If the build runs a tool by path (`$LOOM`, a downloaded copy), say so: `--tool loom=.deps/loom`.

The record holds the file's SHA-256, and the layer that signed exactly those bytes for that tool, checked against its realm's trust root. A binary from anywhere else is recorded as not the layer's, whatever version it reports. The record also lists the **lines of the project's build files that fetch one of the tools themselves** (`cargo install`, a release URL, `LOOM_VERSION=`, …), because a job that writes no record would otherwise go unseen. The search takes the files git tracks in the whole repository, also when the pin is in a subdirectory: everything under `.github/`, plus shell scripts, Makefiles, justfiles, Dockerfiles, Bazel, Nix, TOML, YAML, `*.cmake`, PowerShell, Python, `package.json` and `.pins` files. A tracked file that is not checked out is read from git, which in a partial clone downloads it first; if git cannot give it, the search counts as failed. Whole-line comments and prose are skipped. It reads text and does not run a shell, so it lists a line rather than guess that it is harmless; `accept` of `varve compare-toolchains` takes the written reason. A download that names the layer's own hash is listed too, because the text does not show whether the build enforces it. The Bazel dependency on `rules_wasm_component` is listed too: it brings its own copy of the tools.

It covers which binaries a build uses. It does NOT check whether a layer was withdrawn or has known problems; every run that gets past its arguments says so, and the record has it as `not-checked`.

It records facts and judges none, so it exits 0 also when a tool is not the layer's. All of it is printed too. Something it cannot determine is written down as exactly that.
