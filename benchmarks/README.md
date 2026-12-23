# Comparing HCTR2 and HCTR4

From a Git checkout containing the merge of PR #8, run
`bash benchmarks/compare.sh [baseline-commit]`. The script builds a temporary
release-mode consumer linking current HCTR2 and HCTR4 alongside the historical
HCTR4 package (renamed `original`). It uses the workspace's Rust 1.88
dependency resolution. The optional argument must name a trusted revision
with the same workspace structure and public API.

On ARM64 also run `RUSTFLAGS="--cfg aes_armv8" bash benchmarks/compare.sh`
to enable runtime AES detection for the original HCTR4. This flag only
affects the older AES dependency.

To also measure the dependency versions selected by a consumer on current
stable Rust, run
`CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=allow bash benchmarks/compare.sh`.
The build log records which AES version Cargo selected.
Use a quiet machine for comparisons.

Each BENCH row reports AES key bits, operation, bytes, implementation,
median nanoseconds per operation and 18 raw samples in collection order.
Divide bytes by median nanoseconds to get decimal GB/s. For each case the
harness warms up and calibrates each implementation to roughly 2–4 ms per
sample, then cycles through all six execution orders three times. The setup
measurement includes construction and drop. Other cases reuse a key and
a hot buffer, changing the 16-byte little-endian tweak on each call.
The decryption benchmark accepts arbitrary ciphertext, as permitted by
both modes. All operations run on one thread. These are measurements of
in-memory operations on the host CPU, excluding storage and file system costs.
