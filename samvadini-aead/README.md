# samvadini-aead

Experimental implementation of [Samvadini-AEAD, §§4–5 and Figure 8][paper]
by Avanzi, Chakraborti, Chakraborty and List. Both profiles use Rust 1.88+,
`no_std` and no allocator. The crate forbids unsafe Rust.

| Type | Key | Minimum plaintext | Default tag | Allowed tags |
| --- | --- | --- | --- | --- |
| `Samvadini256` | 32 bytes | 32 bytes | 32 bytes | 16–32 bytes |
| `Samvadini512` | 64 bytes | 64 bytes | 64 bytes | 16–64 bytes |

Use a dedicated key. This mode is deterministic. Repeated plaintext and
associated data under the same key and parameters produce identical
output. A protocol can include a unique record identifier in its associated
data. Encode multiple fields unambiguously. This code has not been audited.

## Usage

```rust
use samvadini_aead::{Error, Samvadini256};

fn seal_record(key: &[u8; 32], id: u64, plaintext: &[u8; 64]) -> Result<[u8; 96], Error> {
    let cipher = Samvadini256::new(key);
    let mut out = [0; 96];
    cipher.seal(&mut out, plaintext, &id.to_le_bytes())?;
    Ok(out)
}
```

Reuse the expanded cipher across records. The output is ciphertext followed
by the tag. Pass both together to `open`. Both operations write only the
required output prefix. For in-place encryption, append `cipher.tag_len()`
bytes of scratch space to the message and call `seal_in_place`. Then
`open_in_place` returns the plaintext prefix, leaving the tag in place.
Authentication uses a constant-time tag comparison before writing plaintext.
All errors leave the destination unchanged.

Prefer full-block tags. If a protocol specifies a shorter tag, set the
length in bytes with `with_tag_len` on both sides. It affects the entire
ciphertext and must be agreed in advance. The paper's commitment bound
depends on half the tag length in bits. This API excludes tags under 16
bytes and the unauthenticated case. Associated data may be empty.

The optional `zeroize` feature clears the stored Threefish key schedules,
MHASH keys and mask on drop. Callers own the original key and buffers.

## Interoperability

The paper parameterizes the mode and gives no single byte format. These
profiles use its A and B sizes. The choices below define the wire format.

- Use Threefish-256 or Threefish-512 with an all-zero Threefish tweak.
  Encode integers, including the key derivation inputs zero and one, in
  little-endian order. Derive all five values as in Figure 8.
- Hash the associated data followed by the tag length in **bits** with
  SHA3-256 or SHA3-512. Append exactly 9 or 10 little-endian bits,
  respectively, with no byte alignment before SHA-3 padding.
- Use MHASH-256 or MHASH-512 from §4.3.1 with little-endian coefficients.
  The first input to the outer keyed hash is the full SHA-3 digest.
  A partial final message block gets a 01 byte followed by zero bytes.
- Apply Mini through two combined blocks, including the tag. In Mini
  line 7, take the undefined `m` to mean the encoded suffix `p`, as in
  Figure 7. Core processes longer records.
- Figure 8, Core line 13 assigns ELK to K′e. Figures 6 and 9 show Ke.
  These profiles follow Figure 8. Encrypt the initial seed first, then
  multiply by x once per block using the reciprocal MHASH polynomial
  (low feedback masks 0x425 and 0x125). Take a prefix of the encrypted
  block whenever fewer than one block of stream is needed.

## Verification

Run `cargo test -p samvadini-aead` and
`cargo bench -p samvadini-aead --bench samvadini`.
The fixed answers in [vectors.txt](tests/vectors.txt) come from a
[separate Python model](tests/vectors.py) using PySkein, PyCryptodome
and carryless integer multiplication with a separate reduction step.
The columns are block size, plaintext size, associated data size, tag
size (all in bytes) and hex-encoded combined output. These are local
test vectors. No interoperability with another Samvadini library has
been established.

[paper]: https://csrc.nist.gov/files/pubs/sp/800/197/iprd/docs/3_samvadini.pdf#page=18
