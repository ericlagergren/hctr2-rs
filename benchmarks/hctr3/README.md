# Comparing HCTR3 with HCTR2 and HCTR4

Run `bash benchmarks/hctr3/run.sh` from the workspace root with both
historical commits in the Git object database. The script builds a temporary
release binary using the workspace MSRV to resolve dependencies. It loads
HCTR2, original HCTR3 and HCTR4 from the first commit of PR #10
(`1fedeed33cdb3fd3ad9ab1367d874dbc54411cfb`), the proposed HCTR4 from
PR #9 (`0b85ea5e01453d5ef1d942349859dd321c1f4ec7`), and HCTR3 from the
working tree. Neither historical revision is a dependency of a published
crate. For a shallow checkout fetch the two commits first.

On ARM64, also run
`RUSTFLAGS="--cfg aes_armv8" bash benchmarks/hctr3/run.sh` to enable
runtime detection of hardware AES in the older AES dependency.
The new backend detects hardware AES by default.

Each BENCH row contains key bits, operation, input bytes, implementation,
median ns/op and all 20 raw ns/op samples in collection order. Divide
bytes by the median time for decimal GB/s. Each implementation warms up
and calibrates independently to a target of at least 2 ms per sample.
Execution order rotates and reverses across rounds. No samples are
removed. The harness checks ciphertext equality between versions of the
same mode before timing. Setup includes key expansion and drop. Other
cases reuse the expanded key and a hot buffer and change a 16-byte
little-endian tweak each time. Decryption consumes arbitrary ciphertext.
These are single-thread in-memory timings, excluding storage I/O.
