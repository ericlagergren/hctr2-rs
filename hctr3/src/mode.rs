use aes::{
    cipher::{consts::U16, BlockDecrypt, BlockEncrypt, Key, KeyInit},
    Block,
};
use polyhash::Polyval;
use sha2::{digest::generic_array::sequence::Split, Digest, Sha256};
#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

use crate::Error;

#[derive(Clone)]
pub(crate) struct Hctr3<C, E> {
    master: C,
    stream: E,
    hash: Polyval,
    mask: u128,
}

#[cfg(feature = "zeroize")]
impl<C, E> Drop for Hctr3<C, E> {
    fn drop(&mut self) {
        self.mask.zeroize();
    }
}

pub(crate) enum Direction {
    Encrypt,
    Decrypt,
}

// SHA-256 encodes the input bit length in 64 bits.
fn validate(message: usize, tweak: u128) -> Result<(), Error> {
    if message < 16 || tweak >= 1 << 61 {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

// The length block already distinguishes aligned and unaligned tails.
// Only an incomplete block gets the 0x01 delimiter.
fn finish(mut hash: Polyval, tail: &[u8]) -> u128 {
    let (blocks, rest) = tail.as_chunks::<16>();
    hash.update_blocks(blocks);
    if !rest.is_empty() {
        let mut pad = [0u8; 16];
        let (bytes, padding) = pad.split_at_mut(rest.len());
        bytes.copy_from_slice(rest);
        if let Some(delimiter) = padding.first_mut() {
            *delimiter = 1;
        }
        hash.update_block(&pad);
        #[cfg(feature = "zeroize")]
        pad.zeroize();
    }
    u128::from_le_bytes(hash.tag().into())
}

impl<C, E> Hctr3<C, E>
where
    C: BlockEncrypt<BlockSize = U16> + BlockDecrypt,
    E: BlockEncrypt<BlockSize = U16> + KeyInit,
{
    pub(crate) fn new(master: C) -> Self {
        // Figure 4, lines 1–3. zig-hctr2 extends Ke for long keys
        // with AES_K(01 ... 01). L uses a different encoding of one.
        let mut key = Key::<E>::default();
        for (part, byte) in key.chunks_mut(16).zip([0, 1]) {
            let mut block = Block::from([byte; 16]);
            master.encrypt_block(&mut block);
            for (dst, src) in part.iter_mut().zip(&block) {
                *dst = *src;
            }
            #[cfg(feature = "zeroize")]
            block.as_mut_slice().zeroize();
        }
        let stream = E::new(&key);
        #[cfg(feature = "zeroize")]
        key.as_mut_slice().zeroize();

        let mut kh = Block::default();
        stream.encrypt_block(&mut kh);
        let hash = Polyval::new_unchecked(kh.as_ref());
        #[cfg(feature = "zeroize")]
        kh.as_mut_slice().zeroize();

        let mut l = Block::from(1u128.to_be_bytes());
        stream.encrypt_block(&mut l);
        let mask = u128::from_le_bytes(l.into());
        #[cfg(feature = "zeroize")]
        l.as_mut_slice().zeroize();
        Self {
            master,
            stream,
            hash,
            mask,
        }
    }

    pub(crate) fn crypt_into(
        &self,
        dst: &mut [u8],
        src: &[u8],
        tweak: &[u8],
        direction: Direction,
    ) -> Result<(), Error> {
        validate(src.len(), tweak.len() as u128)?;
        let dst = dst.get_mut(..src.len()).ok_or(Error::InvalidLength)?;
        dst.copy_from_slice(src);
        self.transform(dst, tweak, direction)
    }

    pub(crate) fn crypt(
        &self,
        data: &mut [u8],
        tweak: &[u8],
        direction: Direction,
    ) -> Result<(), Error> {
        validate(data.len(), tweak.len() as u128)?;
        self.transform(data, tweak, direction)
    }

    fn transform(&self, data: &mut [u8], tweak: &[u8], direction: Direction) -> Result<(), Error> {
        let (first, tail) = data
            .split_first_chunk_mut::<16>()
            .ok_or(Error::InvalidLength)?;

        // The header uses the original tweak length, even though the
        // following block always contains 16 bytes of SHA-256 output.
        let header = ((tweak.len() as u128) << 4) | 2 | u128::from(!tail.len().is_multiple_of(16));
        let (t, _): (Block, _) = Sha256::digest(tweak).split();
        let mut prefix = self.hash.clone();
        prefix.update_block(&header.to_le_bytes());
        prefix.update_block(t.as_ref());

        // Figure 4, lines 6–10. Decryption recovers Y first, then X.
        // Only the central permutation uses the master key here.
        let input = u128::from_le_bytes(*first) ^ finish(prefix.clone(), tail);
        let mut block = Block::from(input.to_le_bytes());
        match direction {
            Direction::Encrypt => self.master.encrypt_block(&mut block),
            Direction::Decrypt => self.master.decrypt_block(&mut block),
        }
        let output = u128::from_le_bytes(block.into());
        self.elk(tail, input ^ output ^ self.mask);
        *first = (output ^ finish(prefix, tail)).to_le_bytes();
        Ok(())
    }

    // ELK starts with AES_Ke(seed). Subsequent inputs multiply by x
    // modulo x^128 + x^7 + x^2 + x + 1 in little-endian order.
    #[allow(
        clippy::indexing_slicing,
        reason = "Each chunk contains at most eight blocks."
    )]
    fn elk(&self, tail: &mut [u8], mut state: u128) {
        let mut stream = [Block::default(); 8];
        for chunk in tail.chunks_mut(8 * 16) {
            let blocks = &mut stream[..chunk.len().div_ceil(16)];
            for block in blocks.iter_mut() {
                *block = state.to_le_bytes().into();
                state = (state << 1) ^ (0x87 & (state >> 127).wrapping_neg());
            }
            self.stream.encrypt_blocks(blocks);
            for (part, block) in chunk.chunks_mut(16).zip(blocks.iter()) {
                for (byte, pad) in part.iter_mut().zip(block) {
                    *byte ^= pad;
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
    use super::{validate, Error};

    #[test]
    fn sha256_length_limit() {
        assert_eq!(validate(16, (1 << 61) - 1), Ok(()));
        assert_eq!(validate(16, 1 << 61), Err(Error::InvalidLength));
    }
}
