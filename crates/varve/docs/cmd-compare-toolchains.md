# varve compare-toolchains --project <name>… --tool <name>… <record>…

Do several projects build with identical tools? Compares what their builds recorded with `varve record-toolchain`: the binaries, not the names of the layers.

**It covers only whether the tools are identical.** It does NOT check whether a layer was withdrawn or has known problems. Every run says so, and `--json` has it as `not_checked`. What `varve status` covers is the pinned layer of one project; neither command answers for the other.

```sh
varve compare-toolchains --project jess --project relay --project gale \
    --tool loom --tool meld --tool synth  jess.json relay.json gale.json
```

Exit 0 means every project named has a record, and every tool named is, in each record, the binary a verified layer signed, and the same one everywhere. On one platform "the same" means equal SHA-256. Between platforms the bytes differ by nature; there it means the same version from the same signed layer.

Anything else exits 1 and says which project and why:

- a tool differs, or is not the pinned layer's;
- a build file fetches one of the tools from elsewhere;
- something **could not be determined**: no record, a tool the record does not mention, build files that could not be searched;
- a record is older than `--max-age-days` (14).

You name the projects and tools, and the records never do: a project that stopped recording would otherwise drop out unnoticed.

## Accepting a difference

`--exceptions <file>` takes differences somebody accepted in writing:

```toml
[[exception]]
project = "gale"
accept  = "differs"               # what is accepted, see below
tool    = "loom"                  # or "*" for a finding about the whole project
reason  = "moves with the next silicon run"
expires = "2027-01-31"            # the last day it holds

[[exception]]
project = "relay"
accept  = "elsewhere"
tool    = "synth"
file    = ".github/workflows/bench.yml"
reason  = "the benchmark compares with an old release"
expires = "2027-01-31"
```

| `accept` | The finding it covers |
|---|---|
| `differs` | the tool is not the one the other projects use |
| `not-from-layer` | the tool is not one a verified layer signed |
| `elsewhere` | a line that fetches the tool; `file` names the file and is required |

One exception covers one kind of finding for one project and tool. Anything undetermined cannot be accepted. A date is required, and a reason of at least three words. Accepted differences are printed every time, and the answer is then "identical except for …", with `"identical": false` and `"passes": true` in the JSON. An expired exception no longer counts, and one that excuses nothing is pointed out.

## Limits

An ended support window is not a finding here either. A record is not signed. The comparison finds drift, not a project that sets out to deceive. The search of build files knows the common ways to fetch a tool and not every one, so let every job that runs these tools write a record.
