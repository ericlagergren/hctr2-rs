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
        _ => {
            hash.update_padded(rest);
            hash.update_block(&trailer.to_le_bytes());
        }
    }
    u128::from_le_bytes(hash.current_tag().into())
}

impl<C: Cipher> Hctr4<C> {
    pub(crate) fn new(cipher: C) -> Self {
        #[cfg_attr(not(feature = "zeroize"), allow(unused_mut))]
        let mut key = cipher.hash_key();
        // Section 5.1 specifies AES_K(0) directly, without key rejection.
        let hash = Polyval::new_unchecked(&key);
        #[cfg(feature = "zeroize")]
        key.zeroize();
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
        let mut hash = self.hash.clone();
        hash.update_padded(tweak);
        let prefix = hash.export();

        // Table 1. For encryption (x, y) = (A, B). For decryption the
        // same two forward calls run with (x, y) = (B, A).
        let x = u128::from_le_bytes(*first) ^ finish(&mut hash, rest, trailer);
        let (second, suffix) = rest
            .split_first_chunk_mut::<16>()
            .ok_or(Error::InvalidLength)?;
        let mut y = u128::from_le_bytes(*second);
        self.cipher.apply(Core {
            x,
            y: &mut y,
            second,
            suffix,
        });
        // Truncate the last keystream byte BEFORE hashing the output.
        if let Some(last) = suffix.last_mut() {
            *last &= mask;
        }
        hash.reset(&prefix);
        *first = (y ^ finish(&mut hash, rest, trailer ^ GAMMA)).to_le_bytes();
        Ok(())
    }
}

// Select the AES backend once per message. Its parallel block count depends
// on the implementation (software, AES-NI, ARMv8 or VAES).
pub(crate) struct Core<'a> {
    suffix: &'a mut [u8],
    x: u128,
    y: &'a mut u128,
    second: &'a mut [u8; 16],
}

impl BlockSizeUser for Core<'_> {
    type BlockSize = U16;
}

pub(crate) trait Cipher {
    fn hash_key(&self) -> [u8; 16];
    fn apply(&self, core: Core<'_>);
}

impl<C: BlockCipherEncrypt<BlockSize = U16>> Cipher for C {
    #[inline]
    fn hash_key(&self) -> [u8; 16] {
        let mut block = Block::default();
        self.encrypt_block(&mut block);
        block.into()
    }

    #[inline]
    fn apply(&self, core: Core<'_>) {
        self.encrypt_with_backend(core);
    }
}

impl BlockCipherEncClosure for Core<'_> {
    #[inline(always)]
    fn call<B: BlockCipherEncBackend<BlockSize = U16>>(self, backend: &B) {
        self.run(
            backend,
            |b, x| b.encrypt_block_inplace(x),
            |b, x| b.encrypt_par_blocks_inplace(x),
            ParBlocks::<B>::default(),
        );
    }
}

// AES 0.8 takes a mutable backend and uses generic-array. AES 0.9
// takes a shared reference and uses hybrid-array. Dispatch once per
// message and share all of the counter and tail logic between them.
#[cfg(target_arch = "x86_64")]
mod aes192;
#[cfg(target_arch = "x86_64")]
pub(crate) use aes192::Aes192Enc;

impl Core<'_> {
    #[inline(always)]
    fn run<B, T, P>(
        self,
        mut backend: B,
        one: impl Fn(&mut B, &mut T),
        many: impl Fn(&mut B, &mut P),
        mut stream: P,
    ) where
        T: Copy + From<[u8; 16]> + Into<[u8; 16]> + AsMut<[u8]> + AsRef<[u8]>,
        P: AsMut<[T]>,
    {
        let mut block = T::from(self.x.to_le_bytes());
        one(&mut backend, &mut block);
        *self.y ^= u128::from_le_bytes(block.into());
        block = T::from(self.y.to_le_bytes());
        one(&mut backend, &mut block);
        *self.second = (self.x ^ u128::from_le_bytes(block.into())).to_le_bytes();
        let seed = self.x ^ *self.y;

        // Equation (8). The length limit keeps the counter below 2^57.
        let mut indices = 1u64..;
        let (blocks, partial) = self.suffix.as_chunks_mut::<16>();
        let mut batches = blocks.chunks_exact_mut(stream.as_mut().len());
        if batches.len() != 0 {
            for batch in &mut batches {
                for (block, i) in stream.as_mut().iter_mut().zip(&mut indices) {
                    *block = (seed ^ u128::from(i)).to_le_bytes().into();
                }
                many(&mut backend, &mut stream);
                for (dst, key) in batch.iter_mut().zip(stream.as_mut()) {
                    *dst = (u128::from_le_bytes(*dst) ^ u128::from_le_bytes((*key).into()))
                        .to_le_bytes();
                }
            }
            #[cfg(feature = "zeroize")]
            for block in stream.as_mut() {
                block.as_mut().zeroize();
            }
        }

        for (dst, i) in batches.into_remainder().iter_mut().zip(&mut indices) {
            block = T::from((seed ^ u128::from(i)).to_le_bytes());
            one(&mut backend, &mut block);
            *dst = (u128::from_le_bytes(*dst) ^ u128::from_le_bytes(block.into())).to_le_bytes();
        }
        if !partial.is_empty() {
            block = T::from((seed ^ u128::from(indices.start)).to_le_bytes());
            one(&mut backend, &mut block);
            for (byte, key) in partial.iter_mut().zip(block.as_ref()) {
                *byte ^= key;
            }
        }
        #[cfg(feature = "zeroize")]
        block.as_mut().zeroize();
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
