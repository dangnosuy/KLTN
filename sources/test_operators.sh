#!/usr/bin/env bash
# Manual per-operator tester -- thin wrapper around `python3 -m operators.tester`
# so it can be called next to test_dataset_and_verifier.sh:
#
#   ./test_operators.sh list
#   ./test_operators.sh show  str_encrypt g1_01
#   ./test_operators.sh build str_encrypt g1_01
#   ./test_operators.sh rebuild str_encrypt g1_01 # byte-identical check (sha256)
#   ./test_operators.sh rebuild --dir build/operators/manual/g1_01_local_thread/str_encrypt/c0000
#   ./test_operators.sh test  str_encrypt g1_01     # needs the Windows VM
#   ./test_operators.sh sweep --ops all --samples g3
#   ./test_operators.sh repl
#
# Works from either the repo root or sources/ (same convention as test_dataset_and_verifier.sh).

set -eo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if ! command -v python3 >/dev/null 2>&1; then
    printf "\033[91m[-] python3 not found\033[0m\n" >&2
    exit 1
fi

exec python3 -m operators.tester "$@"
