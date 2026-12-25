# Before a tag

## The mutation round ran on this content

The full mutation round runs on the pull request and not again on main. So a tag
needs this comparison first. `C` is the full id of the commit to be tagged.

```sh
GH_REPO=pulseengine/varve tools/release/round-check.sh "$C"
```

`release.yml` and `publish-crates.yml` run the same script before they build or
publish anything, and stop if it does not pass. The steps by hand:

1. Main takes only pull requests that are up to date. This prints `true`:

   ```sh
   gh api repos/pulseengine/varve/rules/branches/main --jq '[.[] | select(.type == "required_status_checks") | .parameters.strict_required_status_checks_policy] | any'
   ```

2. The pull request `C` came from, and the last commit of it, `H`:

   ```sh
   gh api "repos/pulseengine/varve/commits/$C/pulls" --jq '.[] | [.number, .head.sha] | @tsv'
   ```

3. Both have the same content. This prints one line:

   ```sh
   for c in "$C" "$H"; do gh api "repos/pulseengine/varve/commits/$c" --jq .commit.tree.sha; done | sort -u
   ```

4. The round on `H` is complete and green. The first command prints only
   `success`, with a count; the count is one more than the number the second one
   prints, because the gate behind the shards is counted as well.

   ```sh
   gh api --paginate "repos/pulseengine/varve/commits/$H/check-runs?per_page=100" --jq '.check_runs[] | select(.name | startswith("cargo mutants (")) | .conclusion' | sort | uniq -c
   git show "$C:.github/workflows/ci.yml" | grep -c -- '- shard:'
   ```

If any step gives another answer, or none, there is no round for this content. A
change of documents only is no exception: its pull request ran no shards, and
the content is not the one of an earlier round. Then run a round on exactly that
commit, with `C` as the newest commit of main, and wait until it is green:

```sh
gh workflow run ci.yml --repo pulseengine/varve --ref main
```

The run names its commit. If main has moved on by then, the round is for the
newer commit, and that is the one to tag.
