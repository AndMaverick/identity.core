#!/usr/bin/env bash
# Repository hygiene gate: no em dashes, no assistant or vendor attribution, no obvious secrets, no dollar figures.
#
# The attribution denylist is kept ROT13-encoded and decoded here at run time. This file is scanned like every other
# file, so it must not contain the terms it forbids; the encoding keeps the check working without storing them in
# plain text. tests/test_hygiene.py proves that each term is still detected and that no file stores any of them.
set -u
cd "$(dirname "$0")/.."
fail=0
# NUL-separated so that unusual file names cannot split into several words or hide a file from the scan.
list() { git ls-files -z -co --exclude-standard | grep -z -v -E '^(\.venv|\.git)/' || true; }
if [ -z "$(list | tr -d '\0' | head -c 1)" ]; then echo "no files to scan (is this a git work tree?)"; exit 2; fi
scan() { list | xargs -0 grep -n -I "$@" 2>/dev/null || true; }  # grep options, then the pattern; the file list is appended by xargs

emdash=$(printf '\342\200\224')
if scan -F -- "$emdash" | head -5 | grep -q .; then echo "em dash found"; fail=1; fi

deny=$(printf '%s\n' pynhqr naguebcvp pb-nhguberq-ol trarengrq\ ol pungtcg bcranv | tr 'A-Za-z' 'N-ZA-Mn-za-m' | paste -sd '|' -)
if scan -i -E -- "$deny" | head -5 | grep -q .; then echo "attribution term found"; fail=1; fi

if scan -E -- '-----BEGIN [A-Z ]*PRIVATE KEY-----' | grep -v -E '^(tools/check_hygiene\.sh|tests/)' | head -5 | grep -q .; then echo "private key material found"; fail=1; fi
if scan -E -- '\$[0-9][0-9,.]*[kKmM]?\b' | grep -v -E '^(tools/check_hygiene\.sh|tests/|src/identity_core/authz/expr\.py)' | head -5 | grep -q .; then echo "dollar figure found"; fail=1; fi
[ $fail -eq 0 ] && echo "hygiene ok"
exit $fail
