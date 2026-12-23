use aes::{
    cipher::{
        consts::U16, BlockCipherEncBackend, BlockCipherEncClosure, BlockCipherEncrypt,
        BlockSizeUser, ParBlocks,
    },
    Block,
};
use polyhash::{Export, Polyval};
#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

use crate::{bits, Error};

// Match the instruction sets used by polyhash's parallel backends.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
cpufeatures::new!(parallel_hash, "pclmulqdq", "ssse3");
#[cfg(target_arch = "aarch64")]
cpufeatures::new!(parallel_hash, "aes");

#[inline]
fn parallel_hash_available() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    {
        !cfg!(feature = "soft") && parallel_hash::get()
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

#[derive(Clone)]
pub(crate) struct Hctr4<C> {
    cipher: C,
    hash: Polyval,
}

#[derive(Clone, Copy)]
pub(crate) enum Side {
    Plaintext,
    Ciphertext,
}

// Equation (26). Switching sides toggles the low bit of the eighth byte.
const GAMMA: u128 = 1 << 56;

impl Side {
    // Equations (7) and (25). Use u128 because the total message length
    // may exceed u64::MAX. Only the length after block one goes on the wire.
    fn trailer(self, data_bits: u128, tweak_bits: u128) -> Result<u128, Error> {
        let rest = data_bits.checked_sub(128).ok_or(Error::InvalidLength)?;
        if !(128..1 << 64).contains(&rest) || tweak_bits >= GAMMA {
            return Err(Error::InvalidLength);
        }
        let tag = match self {
            Self::Plaintext => 0,
            Self::Ciphertext => GAMMA,
        };
        Ok(tweak_bits | tag | (rest << 64))
    }
}

// Appendix E. Return the mask for the final output byte as well.
fn check_packing(bytes: &[u8], len: u128) -> Result<u8, Error> {
    if bytes.len() as u128 != len.div_ceil(8) {
        return Err(Error::InvalidLength);
    }
    let mask = u8::MAX >> (len.wrapping_neg() & 7);
    if mask != u8::MAX && bytes.last().is_some_and(|byte| byte & !mask != 0) {
        return Err(Error::InvalidPadding);
    }
    Ok(mask)
}

#[inline]
fn finish(hash: &mut Polyval, rest: &[u8], trailer: u128) -> u128 {
    // For sectors whose length is a multiple of 128 bytes, the trailer
    // completes an eight-block POLYVAL batch. Avoid eight serial reductions.
    match rest.as_chunks::<16>() {
        ([head @ .., a, b, c, d, e, f, g], []) if head.len() % 8 == 0 => {
            if !head.is_empty() {
                hash.update_blocks(head);
            }
            #[cfg_attr(not(feature = "zeroize"), allow(unused_mut))]
            let mut batch = [*a, *b, *c, *d, *e, *f, *g, trailer.to_le_bytes()];
            hash.update_blocks(&batch);
            #[cfg(feature = "zeroize")]
            batch.zeroize();
        }
        // A partial seventh block has the same layout after zero padding.
        ([head @ .., a, b, c, d, e, f], tail) if head.len() % 8 == 0 && !tail.is_empty() => {
            if !head.is_empty() {
                hash.update_blocks(head);
            }
            let mut batch = [*a, *b, *c, *d, *e, *f, [0; 16], trailer.to_le_bytes()];
            #[allow(
                clippy::indexing_slicing,
                reason = "as_chunks leaves fewer than 16 bytes."
            )]
            batch[6][..tail.len()].copy_from_slice(tail);
            hash.update_blocks(&batch);
            #[cfg(feature = "zeroize")]
            batch.zeroize();
        }
        _ => {
            hash.update_padded(rest);
            hash.update_block(&trailer.to_le_bytes());
        }
    }
    u128::from_le_bytes(hash.current_tag().into())
}

impl<C: BlockCipherEncrypt<BlockSize = U16>> Hctr4<C> {
    pub(crate) fn new(cipher: C) -> Self {
        let mut key = Block::default();
        cipher.encrypt_block(&mut key);
        // Section 5.1 specifies AES_K(0) directly, without key rejection.
        let hash = Polyval::new_unchecked(key.as_ref());
        #[cfg(feature = "zeroize")]
        key.as_mut_slice().zeroize();
        Self { cipher, hash }
    }

    pub(crate) fn crypt_into(
        &self,
        dst: &mut [u8],
        src: &[u8],
        tweak: &[u8],
        side: Side,
    ) -> Result<(), Error> {
        let trailer = side.trailer(bits(src), bits(tweak))?;
        let dst = dst.get_mut(..src.len()).ok_or(Error::InvalidLength)?;
        dst.copy_from_slice(src);
        self.transform(dst, tweak, trailer, u8::MAX)
    }

    pub(crate) fn crypt_bits(
        &self,
        data: &mut [u8],
        data_bits: u128,
        tweak: &[u8],
        tweak_bits: u128,
        side: Side,
    ) -> Result<(), Error> {
        let trailer = side.trailer(data_bits, tweak_bits)?;
        check_packing(tweak, tweak_bits)?;
        let mask = check_packing(data, data_bits)?;
        self.transform(data, tweak, trailer, mask)
    }

    fn transform(
        &self,
        data: &mut [u8],
        tweak: &[u8],
        trailer: u128,
        mask: u8,
    ) -> Result<(), Error> {
        let (first, rest) = data
            .split_first_chunk_mut::<16>()
            .ok_or(Error::InvalidLength)?;
        // One full tweak block plus 3..=6 full data blocks and the
        // trailer fit into a single parallel POLYVAL reduction per side.
        // Avoid extra multiplications on the portable backend.
        if matches!(rest.len(), 48 | 64 | 80 | 96) && parallel_hash_available() {
            if let ([t], []) = tweak.as_chunks::<16>() {
                return self.rounds(first, rest, trailer, mask, |data, len| {
                    self.short_hash(*t, data, len)
                });
            }
        }
        let mut hash = self.hash.clone();
        hash.update_padded(tweak);
        let prefix = hash.export();
        self.rounds(first, rest, trailer, mask, |data, len| {
            hash.reset(&prefix);
            finish(&mut hash, data, len)
        })
    }

    #[inline]
    fn short_hash(&self, t: [u8; 16], data: &[u8], len: u128) -> u128 {
        let mut hash = self.hash.clone();
        // The accumulator starts at zero, so leading zero blocks have
        // no effect. The trailer still encodes the original bit lengths.
        let z = [0; 16];
        let l = len.to_le_bytes();
        #[cfg_attr(not(feature = "zeroize"), allow(unused_mut))]
        let mut batch = match data.as_chunks::<16>() {
            ([a, b, c], []) => [z, z, z, t, *a, *b, *c, l],
            ([a, b, c, d], []) => [z, z, t, *a, *b, *c, *d, l],
            ([a, b, c, d, e], []) => [z, t, *a, *b, *c, *d, *e, l],
            ([a, b, c, d, e, f], []) => [t, *a, *b, *c, *d, *e, *f, l],
            _ => {
                hash.update_block(&t);
                return finish(&mut hash, data, len);
            }
        };
        hash.update_blocks(&batch);
        #[cfg(feature = "zeroize")]
        batch.zeroize();
        u128::from_le_bytes(hash.current_tag().into())
    }

    #[inline(always)]
    fn rounds(
        &self,
        first: &mut [u8; 16],
        rest: &mut [u8],
        trailer: u128,
        mask: u8,
        mut tag: impl FnMut(&[u8], u128) -> u128,
    ) -> Result<(), Error> {
        // Table 1. For encryption (x, y) = (A, B). For decryption the
        // same two forward calls run with (x, y) = (B, A).
        let x = u128::from_le_bytes(*first) ^ tag(rest, trailer);
        let (second, suffix) = rest
            .split_first_chunk_mut::<16>()
            .ok_or(Error::InvalidLength)?;
        let mut y = u128::from_le_bytes(*second);
        self.cipher.encrypt_with_backend(Core {
            x,
            y: &mut y,
            second,
            suffix,
        });
        // Truncate the last keystream byte BEFORE hashing the output.
        if let Some(last) = suffix.last_mut() {
            *last &= mask;
        }
        *first = (y ^ tag(rest, trailer ^ GAMMA)).to_le_bytes();
        Ok(())
    }
}

// Select the AES backend once per message. Its parallel block count depends
// on the implementation (software, AES-NI, ARMv8 or VAES).
struct Core<'a> {
    suffix: &'a mut [u8],
    x: u128,
    y: &'a mut u128,
    second: &'a mut [u8; 16],
}

impl BlockSizeUser for Core<'_> {
    type BlockSize = U16;
}

impl BlockCipherEncClosure for Core<'_> {
    #[inline(always)]
    fn call<B: BlockCipherEncBackend<BlockSize = U16>>(self, backend: &B) {
        let mut block = Block::from(self.x.to_le_bytes());
        backend.encrypt_block_inplace(&mut block);
        *self.y ^= u128::from_le_bytes(block.0);
        block = Block::from(self.y.to_le_bytes());
        backend.encrypt_block_inplace(&mut block);
        *self.second = (self.x ^ u128::from_le_bytes(block.0)).to_le_bytes();
        let seed = self.x ^ *self.y;

        // Equation (8). The length limit keeps the counter below 2^57.
        let mut indices = 1u64..;
        let (blocks, partial) = Block::slice_as_chunks_mut(self.suffix);
        let (batches, tail) = ParBlocks::<B>::slice_as_chunks_mut(blocks);
        if !batches.is_empty() {
            let mut stream = ParBlocks::<B>::default();
            for batch in batches {
                for (block, i) in stream.iter_mut().zip(&mut indices) {
                    *block = (seed ^ u128::from(i)).to_le_bytes().into();
                }
                backend.encrypt_par_blocks_inplace(&mut stream);
                for (dst, key) in batch.iter_mut().zip(&stream) {
                    *dst = (u128::from_le_bytes(dst.0) ^ u128::from_le_bytes(key.0))
                        .to_le_bytes()
                        .into();
                }
            }
            #[cfg(feature = "zeroize")]
            stream.as_flattened_mut().zeroize();
        }

        for (dst, i) in tail.iter_mut().zip(&mut indices) {
            block = Block::from((seed ^ u128::from(i)).to_le_bytes());
            backend.encrypt_block_inplace(&mut block);
            dst.0 = (u128::from_le_bytes(dst.0) ^ u128::from_le_bytes(block.0)).to_le_bytes();
        }
        if !partial.is_empty() {
            block = Block::from((seed ^ u128::from(indices.start)).to_le_bytes());
            backend.encrypt_block_inplace(&mut block);
            for (byte, key) in partial.iter_mut().zip(&block) {
                *byte ^= key;
            }
        }
        #[cfg(feature = "zeroize")]
        block.as_mut_slice().zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Side};

    #[test]
    fn trailer_boundaries() {
        let max_tweak = (1u128 << 56) - 1;
        let max_message = (1u128 << 64) + 127;
        assert_eq!(Side::Plaintext.trailer(256, 0), Ok(128 << 64));
        assert_eq!(
            Side::Ciphertext.trailer(max_message, max_tweak),
            Ok(0xffff_ffff_ffff_ffff_01ff_ffff_ffff_ffff)
        );
        assert_eq!(
            Side::Plaintext.trailer(max_message + 1, 0),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            Side::Plaintext.trailer(256, max_tweak + 1),
            Err(Error::InvalidLength)
        );
    }
}
