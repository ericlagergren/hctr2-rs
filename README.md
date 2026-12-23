# HCTR2, HCTR3 and HCTR4

This Cargo workspace contains three length-preserving, tweakable ciphers.
All three crates support AES-128, AES-192, and AES-256 without an allocator.

| Crate | Minimum message | AES operations for decryption |
| --- | --- | --- |
| [`hctr2`](https://docs.rs/hctr2) (workspace root) | 16 bytes | One inverse call and forward calls for the suffix |
| [`hctr3`](hctr3/README.md) | 16 bytes | One inverse call and forward calls for the suffix |
| [`hctr4`](hctr4/README.md) | 32 bytes | Forward calls only |

The formats are incompatible. None authenticates the ciphertext.
Run `cargo test` for all three crates or select one with `cargo test -p hctr4`.

## hctr2

[![Docs][docs-img]][docs-link]

Length-preserving encryption algorithm https://eprint.iacr.org/2021/1441.pdf

## Installation

```toml
[dependencies]
hctr2 = "0.3"
```

## Performance

The performance of HCTR2 is primarily determined by the XCTR and
POLYVAL implementations. This crate provides ARMv8 and x86/x86-64
SIMD XCTR implementations and uses a hardware-accelerated
POLYVAL implementation (see [polyhash](https://docs.rs/polyhash)).

### Results

#### M1

```
test bench_hctr2_aes128_4096 ... bench:       9,201 ns/iter (+/- 134) = 445 MB/s
test bench_hctr2_aes128_512  ... bench:       1,144 ns/iter (+/- 37) = 447 MB/s
test bench_hctr2_aes128_8192 ... bench:      18,386 ns/iter (+/- 233) = 445 MB/s
test bench_hctr2_aes256_4096 ... bench:       9,545 ns/iter (+/- 172) = 429 MB/s
test bench_hctr2_aes256_512  ... bench:       1,177 ns/iter (+/- 21) = 435 MB/s
test bench_hctr2_aes256_8192 ... bench:      18,922 ns/iter (+/- 242) = 432 MB/s
```

For reference, here are the numbers for the reference
C [implementation](https://github.com/google/hctr2).

| CPU     | ISA   | Frequency | Cycles per byte | API  |
| ---     | ---   | ---       | ---             | ---  |
| RK3399  | ARMv8 | 1.8 GHz   | 1.8             | simd |
| Skylake | x86   | 3.9 GHz   | 1.2             | simd |

See also
[github.com/ericlagergren/hctr2](https://github.com/ericlagergren/hctr2)
and
[github.com/jedisct1/zig-hctr2](https://github.com/jedisct1/zig-hctr2).

## Security

### Disclosure

This project uses full disclosure. If you find a security bug in
an implementation, please e-mail me or create a GitHub issue.

### Disclaimer

You should only use cryptography libraries that have been
reviewed by cryptographers or cryptography engineers. While I am
a cryptography engineer, I'm not your cryptography engineer, and
I have not had this project reviewed by any other cryptographers.

[//]: # (badges)

[docs-img]: https://docs.rs/hctr2/badge.svg
[docs-link]: https://docs.rs/hctr2
