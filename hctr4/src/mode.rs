use aes::{
    cipher::{consts::U16, BlockEncrypt},
    Block,
};
use polyhash::Polyval;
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

fn finish(mut hash: Polyval, rest: &[u8], trailer: u128) -> u128 {
    hash.update_padded(rest);
    hash.update_block(&trailer.to_le_bytes());
    u128::from_le_bytes(hash.tag().into())
}

impl<C: BlockEncrypt<BlockSize = U16>> Hctr4<C> {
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

    fn encrypt(&self, x: u128) -> u128 {
        let mut block = Block::from(x.to_le_bytes());
        self.cipher.encrypt_block(&mut block);
        u128::from_le_bytes(block.into())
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
        let mut prefix = self.hash.clone();
        prefix.update_padded(tweak);

        // Table 1. For encryption (x, y) = (A, B). For decryption the
        // same two forward calls run with (x, y) = (B, A).
        let x = u128::from_le_bytes(*first) ^ finish(prefix.clone(), rest, trailer);
        let (second, suffix) = rest
            .split_first_chunk_mut::<16>()
            .ok_or(Error::InvalidLength)?;
        let y = u128::from_le_bytes(*second) ^ self.encrypt(x);
        *second = (x ^ self.encrypt(y)).to_le_bytes();
        self.xctr(suffix, x ^ y);
        // Truncate the last keystream byte BEFORE hashing the output.
        if let Some(last) = suffix.last_mut() {
            *last &= mask;
        }
        *first = (y ^ finish(prefix, rest, trailer ^ GAMMA)).to_le_bytes();
        Ok(())
    }

    // Equation (8). Give AES up to eight independent counters at once,
    // including only the blocks needed for the final partial batch.
    #[allow(
        clippy::indexing_slicing,
        reason = "Each chunk contains at most eight blocks."
    )]
    fn xctr(&self, suffix: &mut [u8], seed: u128) {
        let mut counters = 1u128..;
        let mut stream = [Block::default(); 8];
        for chunk in suffix.chunks_mut(8 * 16) {
            let blocks = &mut stream[..chunk.len().div_ceil(16)];
            for (block, index) in blocks.iter_mut().zip(&mut counters) {
                *block = (seed ^ index).to_le_bytes().into();
            }
            self.cipher.encrypt_blocks(blocks);
            for (part, block) in chunk.chunks_mut(16).zip(blocks.iter()) {
                for (byte, key) in part.iter_mut().zip(block) {
                    *byte ^= key;
                }
            }
        }
        #[cfg(feature = "zeroize")]
        for block in &mut stream {
            block.as_mut_slice().zeroize();
        }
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
