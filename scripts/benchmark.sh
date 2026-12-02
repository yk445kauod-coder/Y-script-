#!/usr/bin/env bash
# Convenience wrapper: build, then run the lab benchmark under sudo.
set -euo pipefail

cd "$(dirname "$0")/.."
make build
sudo SIZE="${SIZE:-16777216}" CLIENTS="${CLIENTS:-1 2 4}" bash lab/bench.sh
