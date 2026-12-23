#!/usr/bin/env bash
# Fuzz one target the way `cargo fuzz run` does, without building it
# (REQ-FUZZBUILD-001): the binary in fuzz-bin/ comes from this run's build job,
# and FUZZ_SUMS carries the digests that job computed. The digests travel as a
# job output, not in the artifact, so a replaced artifact does not match them.
#
#   FUZZ_SUMS="<sha256>  <target>..." tools/ci/fuzz-target.sh <target> <seconds>
set -euo pipefail
target=$1
secs=$2

sum=$(grep -E "^[0-9a-f]{64}  ${target}\$" <<<"${FUZZ_SUMS:-}" || true)
if [ -z "$sum" ] || [ "$(wc -l <<<"$sum")" -ne 1 ]; then
  echo "::error::the build job gave no single digest for $target, so it was not fuzzed"
  exit 1
fi
if ! (cd fuzz-bin && sha256sum -c - <<<"$sum"); then
  echo "::error::$target is not the binary this run built, so it was not fuzzed"
  exit 1
fi

chmod +x "fuzz-bin/$target"
new=fuzz/corpus-new/$target
mkdir -p "$new" "fuzz/corpus/$target" fuzz/corpus-found "fuzz/artifacts/$target"
# libFuzzer writes new inputs to the first directory and only reads the others.
# The ASAN option and the artifact prefix are cargo-fuzz's own (0.13.1,
# src/project.rs).
ASAN_OPTIONS=detect_odr_violation=0 "fuzz-bin/$target" \
  "-artifact_prefix=fuzz/artifacts/$target/" \
  "-max_total_time=$secs" -rss_limit_mb=4096 \
  "$new" "fuzz/corpus/$target" fuzz/corpus-found
