#!/bin/bash
set -e
cd "$(dirname "$0")"

if ! command -v cargo >/dev/null 2>&1; then
    echo "error: cargo not found." >&2
    echo "Install Rust from https://rustup.rs and run ./install.sh again." >&2
    exit 1
fi

echo "Running tests..."
cargo test --manifest-path native/Cargo.toml

echo "Building evtx_viewer (release)..."
cargo build --release --manifest-path native/Cargo.toml

echo
echo "Done. Start the viewer with ./run.sh"
