# hctr3

This crate implements the HCTR3 tweakable cipher from
[Avanzi et al., §3, Figure 4](https://csrc.nist.gov/files/pubs/sp/800/197/iprd/docs/3_samvadini.pdf#page=11)
using AES, SHA-256 and POLYVAL. It supports Rust 1.88+, uses `no_std`,
and requires no allocator.

**HCTR3 does not authenticate ciphertext.** A wrong key, a wrong tweak
or modified ciphertext can yield incorrect plaintext without an error.
Use a dedicated key. Repeating a key and tweak reveals repeated messages.
This implementation has not been independently reviewed.

## Usage

Choose `Hctr3Aes128`, `Hctr3Aes192` or `Hctr3Aes256` for a 16-, 24- or
32-byte key. Messages may be any byte length from 16 onward. The tweak
may be empty and must be shorter than 2⁶¹ bytes.

```rust
use hctr3::{Error, Hctr3Aes256};

fn encrypt_sector(key: &[u8; 32], index: u64, sector: &mut [u8]) -> Result<(), Error> {
    let cipher = Hctr3Aes256::new(key);
    cipher.seal_in_place(sector, &index.to_le_bytes())
}
```

Reuse the cipher across sectors. Decrypt with `open_in_place` and the
original tweak. For separate buffers use `seal` or `open`. Only the
first `src.len()` output bytes are written. Errors leave output unchanged.

## Byte encoding

The paper gives a general construction. For interoperability, AES-128
and AES-256 follow [zig-hctr2](https://github.com/jedisct1/zig-hctr2/blob/cb43117aa04102ba27fa3209bf525533e9009068/src/hctr3.zig).
**AES-192 is a workspace extension** using the same truncation rule.

- The central AES permutation uses the master key K, as in Figure 4,
  line 7. The stream key Ke takes as many bytes as K from the beginning
  of AES-K(00 … 00) concatenated with AES-K(01 … 01). The second input
  contains sixteen 01 bytes.
- The POLYVAL key is AES-Ke(00 … 00). The mask L is AES-Ke(00 … 00 01)
  with only the last byte set.
- Each POLYVAL input starts with the little-endian 128-bit encoding of
  `16 * tweak_len_bytes + 2 + partial`, then the first 16 bytes of
  SHA-256(tweak), then the message tail. The length refers to the
  original tweak. For an incomplete final block, `partial` is 1 and
  the tail is padded with 01 followed by zeros. Otherwise `partial` is
  0 and there is no padding.
- ELK encrypts the seed first, even for a one-byte tail. Each next
  input multiplies the previous one by x modulo x¹²⁸ + x⁷ + x² + x + 1
  in little-endian order. Truncate only the final keystream block.

## Verification

`cargo test -p hctr3` checks fixed ciphertexts, 420 length combinations
per AES key size and buffer contracts. AES-128 and AES-256 use outputs
from the linked Zig implementation. AES-192 uses a separate Python model.
To exercise software AES and POLYVAL run
`RUSTFLAGS='--cfg aes_backend="soft"' cargo test -p hctr3 --features soft`.
Run `cargo bench -p hctr3 --bench hctr3` for in-place encryption and
decryption with a 16-byte tweak and key expansion outside the timed loop.
