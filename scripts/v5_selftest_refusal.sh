#!/usr/bin/env bash
# Regression for #785: when the self-test refuses a changed tree, it must leave every file
# exactly as it was. Runs in its own throwaway clone; never touches the starting checkout.
set -uo pipefail
src="$(cd "$(dirname "$0")/.." && pwd)"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/v5-refusal.XXXXXX") || exit 2
trap 'rm -rf -- "$tmp"' EXIT
git clone -q --no-hardlinks -- "$src" "$tmp/repo" || exit 2
r="$tmp/repo"
# The two markers from #785, plus the self-test as it is on disk now.
cp "$src/scripts/v5_gate_selftest.sh" "$r/scripts/v5_gate_selftest.sh"
mkdir -p "$r/v5/internal/selftestx"
printf 'package files\n\n// sentinel %s\n' "$RANDOM$RANDOM" > "$r/v5/internal/files/zz_sentinel_test.go"
printf 'sentinel %s\n' "$RANDOM$RANDOM" > "$r/v5/internal/selftestx/sentinel.txt"
sum(){ (cd "$r" && shasum -a 256 v5/internal/files/zz_sentinel_test.go v5/internal/selftestx/sentinel.txt); }
before=$(sum)
"$r/scripts/v5_gate_selftest.sh" >"$tmp/out" 2>&1; code=$?
after=$(sum 2>&1)
if [ "$code" -eq 2 ] && [ "$before" = "$after" ] && grep -q "commit first" "$tmp/out"; then
  echo "ok   refusal keeps both markers byte-for-byte (exit 2)"
else
  echo "FAIL refusal: exit $code"; cat "$tmp/out"; diff <(echo "$before") <(echo "$after"); exit 1
fi
