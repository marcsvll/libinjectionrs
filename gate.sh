#!/usr/bin/env bash
# This fork's gate (NEBLINA.md): the crate's test suite, which reads the C library's test
# vectors from the libinjection-c submodule.
set -euo pipefail
cd "$(dirname "$0")"
[ -f libinjection-c/src/sqlparse_data.json ] || { echo "gate: run git submodule update --init first" >&2; exit 2; }
[ -z "$(git status --porcelain)" ] || { echo "gate: commit or stash first" >&2; exit 2; }
echo "==> test"; cargo test -p libinjectionrs
echo "gate: passed for $(git rev-parse --short HEAD)"
