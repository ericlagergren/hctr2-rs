#!/usr/bin/env bash
# Build all three implementations into one release executable. The temporary
# workspace keeps the historical dependency out of both published crates.
set -euo pipefail
cd "$(dirname "$0")/.."
base=$(git rev-parse --verify "${1:-d1b9a7fb6eb1057718faa73de8f41b3ca31a5b86}^{commit}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git archive "$base" Cargo.toml src hctr4 benches | tar -x -C "$work"
sed -i 's/^name = "hctr4"$/name = "original"/' "$work/hctr4/Cargo.toml"
mkdir "$work/compare"
cp benchmarks/compare.rs "$work/compare/main.rs"
cat > "$work/compare/Cargo.toml" <<TOML
[workspace]
resolver = "3"
[package]
name = "compare"
version = "0.0.0"
edition = "2021"
rust-version = "1.88"
publish = false
[[bin]]
name = "compare"
path = "main.rs"
[dependencies]
hctr2 = { path = "$PWD" }
original = { path = "../hctr4" }
hctr4 = { path = "$PWD/hctr4" }
TOML
echo "HCTR4 baseline $base, current $(git rev-parse HEAD), RUSTFLAGS=${RUSTFLAGS:-}"
echo "CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=${CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS:-fallback}"
rustc -Vv
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/compare}"
cargo tree --manifest-path "$work/compare/Cargo.toml" --depth 2
cargo run --release --manifest-path "$work/compare/Cargo.toml"
