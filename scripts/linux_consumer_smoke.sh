#!/bin/sh
# Runs inside a minimal container with network=none. No Python or compiler required.
set -eu
export HOME=/tmp/hguet-consumer
mkdir -p "$HOME"
cd "$HOME"
cat /etc/os-release
getconf GNU_LIBC_VERSION
test "$(uname -m)" = x86_64
test "$(ls /sys/class/net)" = lo
if command -v cargo || command -v rustc; then
    echo 'FAIL: compiler unexpectedly present in consumer image' >&2
    exit 1
fi
bin=/package/hguet
"$bin" --help >/dev/null
version_output="$("$bin" --version)"
printf '%s\n' "$version_output"
printf '%s\n' "$version_output" | grep -Eq '^hguet 0\.1\.0-alpha\.1 \(unreleased candidate\)
"$bin" demo --json >demo.json
"$bin" lab payment --json >lab.json
"$bin" report /fixture --offline --encoding base64 --json >report.json
grep -Eq '"signing_authorization"[[:space:]]*:[[:space:]]*"NOT_AUTHORIZED"' report.json
grep -Eq '"execution_proven"[[:space:]]*:[[:space:]]*false' report.json
"$bin" diff /fixture /fixture --offline --encoding base64 --json >diff.json
grep -Eq '"relation"[[:space:]]*:[[:space:]]*"IDENTICAL_TRANSACTION_BYTES"' diff.json
grep -Eq '"signing_authorization"[[:space:]]*:[[:space:]]*"NOT_AUTHORIZED"' diff.json
"$bin" report /fixture --offline --encoding base64 --html >report.html
grep -q '<!doctype html>' report.html
grep -q NOT_AUTHORIZED report.html
printf 'not a Solana transaction' >malformed
code=0
"$bin" report malformed --offline >/dev/null 2>&1 || code=$?
test "$code" -eq 40
code=0
"$bin" check /fixture --mode local --network devnet --encoding base64 >/dev/null 2>&1 || code=$?
case "$code" in 20|30) ;; *) exit 1 ;; esac
echo "PASS: minimal offline Linux consumer userspace"

grep -Eq '"package_version"[[:space:]]*:[[:space:]]*"0\.1\.0-alpha\.1"' /package/BUILD-INFO.json
"$bin" demo --json >demo.json
"$bin" lab payment --json >lab.json
"$bin" report /fixture --offline --encoding base64 --json >report.json
grep -Eq '"signing_authorization"[[:space:]]*:[[:space:]]*"NOT_AUTHORIZED"' report.json
grep -Eq '"execution_proven"[[:space:]]*:[[:space:]]*false' report.json
"$bin" diff /fixture /fixture --offline --encoding base64 --json >diff.json
grep -Eq '"relation"[[:space:]]*:[[:space:]]*"IDENTICAL_TRANSACTION_BYTES"' diff.json
grep -Eq '"signing_authorization"[[:space:]]*:[[:space:]]*"NOT_AUTHORIZED"' diff.json
"$bin" report /fixture --offline --encoding base64 --html >report.html
grep -q '<!doctype html>' report.html
grep -q NOT_AUTHORIZED report.html
printf 'not a Solana transaction' >malformed
code=0
"$bin" report malformed --offline >/dev/null 2>&1 || code=$?
test "$code" -eq 40
code=0
"$bin" check /fixture --mode local --network devnet --encoding base64 >/dev/null 2>&1 || code=$?
case "$code" in 20|30) ;; *) exit 1 ;; esac
echo "PASS: minimal offline Linux consumer userspace"
