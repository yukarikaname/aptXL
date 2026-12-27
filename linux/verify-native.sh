#!/bin/sh
# Native Linux verification of aptx-r3 — same gates as CI.
# Runs on bare Linux or inside any container (proven: Fedora 45 x86_64,
# distrobox `dev` container on the owner's machine, 122/122 green).
set -eu
cd "$(dirname "$0")/.."

command -v cargo >/dev/null 2>&1 || {
    echo "cargo not found — install rustup (stable) first" >&2
    exit 1
}

echo "== fmt =="
cargo fmt --all --check

echo "== clippy (deny warnings) =="
cargo clippy --workspace --all-targets -- -D warnings

echo "== tests (release) =="
cargo test --release --workspace

echo "== bench smoke (true-seed process path) =="
cargo run --release -p aptx-bench process

echo "native Linux verification: OK"
