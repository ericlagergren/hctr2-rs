#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
base=1fedeed33cdb3fd3ad9ab1367d874dbc54411cfb
four=0b85ea5e01453d5ef1d942349859dd321c1f4ec7
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The two historical versions stay outside the published dependency graph.
for rev in "$base" "$four"; do
    mkdir "$work/$rev"
    git archive "$rev" Cargo.toml src benches hctr4 | tar -x -C "$work/$rev"
done
git archive "$base" hctr3 | tar -x -C "$work/$base"
sed -i '1,/^name = "hctr3"$/s/^name = "hctr3"$/name = "original3"/' "$work/$base/hctr3/Cargo.toml"
sed -i 's/^name = "hctr4"$/name = "proposed4"/' "$work/$four/hctr4/Cargo.toml"
mkdir "$work/compare"
cp benchmarks/hctr3/compare.rs "$work/compare/main.rs"
cat >"$work/compare/Cargo.toml" <<TOML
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
hctr2 = { path = "../$base" }
original3 = { path = "../$base/hctr3" }
hctr3 = { path = "$PWD/hctr3" }
hctr4 = { path = "../$base/hctr4" }
proposed4 = { path = "../$four/hctr4" }
TOML

echo "baseline=$base hctr3=$(git rev-parse HEAD) proposed4=$four RUSTFLAGS=${RUSTFLAGS:-}"
rustc -Vv
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/compare3}"
cargo tree --manifest-path "$work/compare/Cargo.toml" --depth 2
cargo run --release --manifest-path "$work/compare/Cargo.toml"
