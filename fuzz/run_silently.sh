#!/bin/bash
# Run the name-scope fuzzer and say only whether it found something.
#
# usage: fuzz/run_silently.sh SECONDS RECIPIENT_FILE OUT_FILE
#
# The repository is public, and so are its Actions logs and artifacts. An input that
# breaks the property is a vulnerability nobody has reported yet, so nothing the fuzzer
# prints reaches standard output: it goes to a log in a temporary directory. When the
# run stops with a finding (or for any other reason), the log and the input are
# encrypted with age to the public key in RECIPIENT_FILE and written to OUT_FILE, and
# the script exits 1. Only the holder of the private key can read them. A clean run
# prints how many inputs it tried and exits 0.
set -uo pipefail

seconds=$1
recipient=$2
out=$3

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/corpus" "$work/found"
cp fuzz/corpus/name_scope/* "$work/corpus/"

python fuzz/name_scope.py "$work/corpus" fuzz/regressions/name_scope \
    -dict=fuzz/name_scope.dict -max_len=256 -len_control=0 -use_value_profile=1 \
    -max_total_time="$seconds" -artifact_prefix="$work/found/" > "$work/fuzz.log" 2>&1
status=$?

runs=$(sed -n 's/^Done \([0-9][0-9]*\) runs.*/\1/p' "$work/fuzz.log" | tail -1)
if [ "$status" -eq 0 ]; then
    echo "fuzz: ${runs:-an unknown number of} inputs in ${seconds}s, nothing found"
    exit 0
fi

if ! tar -C "$work" -czf - fuzz.log found | age -R "$recipient" -o "$out"; then
    echo "fuzz: the run stopped with status $status, and encrypting what it found failed: nothing was kept"
    exit 2
fi
echo "fuzz: the run stopped with status $status; what it found is encrypted in $out"
exit 1
