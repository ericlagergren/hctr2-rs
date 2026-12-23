# hctr4

This crate implements the single-key AES–POLYVAL construction from
[HCTR4, Table 1 and §5.1](https://opencryptology.org/2026/3529.pdf).
Encryption and decryption both use the forward AES key schedule.
The crate supports Rust 1.88+, uses `no_std`, and requires no allocator.

**HCTR4 provides no authentication.** A wrong key, a wrong tweak, or
modified ciphertext can yield incorrect plaintext without an error.
Use a dedicated key. This implementation has not been independently reviewed.

## Usage

Choose `Hctr4Aes128`, `Hctr4Aes192`, or `Hctr4Aes256` for a 16-, 24-, or
32-byte AES key. Both directions preserve the exact input length.

```rust
use hctr4::{Error, Hctr4Aes256};

fn encrypt_sector(key: &[u8; 32], index: u64, sector: &mut [u8]) -> Result<(), Error> {
    let cipher = Hctr4Aes256::new(key);
    cipher.seal_in_place(sector, &index.to_le_bytes())
}
```

Reuse the cipher across sectors. For separate buffers, use `seal` or
`open`. For in-place decryption, use `open_in_place`.

Byte-oriented messages start at 32 bytes. Tweaks may be empty. For
non-byte-aligned inputs, `seal_bits_in_place` and `open_bits_in_place`
follow Appendix E. Supply the exact bit lengths and pack the final
bits into the low end of the last byte. Unused high bits must be zero.

## Verification

Run `cargo test -p hctr4` for the paper's 257-bit example and additional
known-answer and rejection tests. To exercise the software implementations
of both AES and POLYVAL run
`RUSTFLAGS='--cfg aes_backend="soft"' cargo test -p hctr4 --features soft`.
