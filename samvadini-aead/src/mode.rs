use subtle::ConstantTimeEq;
use threefish::{Threefish256, Threefish512};
#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

use crate::{
    block::{tweak, Block},
    Error,
};

pub(crate) trait Cipher<const W: usize> {
    fn init(key: &Block<W>) -> Self;
    fn encrypt(&self, block: Block<W>) -> Block<W>;
    fn decrypt(&self, block: Block<W>) -> Block<W>;
}

macro_rules! impl_cipher {
    ($cipher:ty, $words:literal) => {
        impl Cipher<$words> for $cipher {
            fn init(key: &Block<$words>) -> Self {
                Self::new_with_tweak_u64(&key.0, &[0; 2])
            }

            fn encrypt(&self, mut block: Block<$words>) -> Block<$words> {
                self.encrypt_block_u64(&mut block.0);
                block
            }

            fn decrypt(&self, mut block: Block<$words>) -> Block<$words> {
                self.decrypt_block_u64(&mut block.0);
                block
            }
        }
    };
}
impl_cipher!(Threefish256, 4);
impl_cipher!(Threefish512, 8);

#[derive(Clone)]
pub(crate) struct Mode<C, const W: usize, const N: usize> {
    e: C,
    e_prime: C,
    kh: Block<W>,
    kh_prime: Block<W>,
    mask: Block<W>,
    pub(crate) tag_len: usize,
}

#[cfg(feature = "zeroize")]
impl<C, const W: usize, const N: usize> Drop for Mode<C, W, N> {
    fn drop(&mut self) {
        self.kh.0.zeroize();
        self.kh_prime.0.zeroize();
        self.mask.0.zeroize();
    }
}

// The inverse permutation and tag check only read the ciphertext.
// No destination is touched until verification succeeds.
pub(crate) struct Verified<const W: usize> {
    x: Block<W>,
    t: Block<W>,
    stream: Stream<W>,
}

enum Stream<const W: usize> {
    Mini(Block<W>),
    Core(Block<W>),
}

impl<C: Cipher<W>, const W: usize, const N: usize> Mode<C, W, N> {
    pub(crate) fn new(key: &[u8; N], tag_len: usize) -> Self {
        fn expand<C: Cipher<W>, const W: usize>(key: Block<W>) -> C {
            #[cfg(feature = "zeroize")]
            let mut key = key;
            let cipher = C::init(&key);
            #[cfg(feature = "zeroize")]
            key.0.zeroize();
            cipher
        }
        let master: C = expand(Block::load(key));
        let derive = |input| -> C { expand(master.encrypt(input)) };
        // Figure 8 uses little-endian bin(1) for both K'e and L.
        let e = derive(Block::ZERO);
        let e_prime = derive(Block::integer(1));
        Self {
            kh: e.encrypt(Block::ZERO),
            kh_prime: e_prime.encrypt(Block::ZERO),
            mask: e.encrypt(Block::integer(1)),
            e,
            e_prime,
            tag_len,
        }
    }

    pub(crate) fn message_len(&self, combined: usize) -> Result<usize, Error> {
        combined
            .checked_sub(self.tag_len)
            .filter(|&len| len >= N)
            .ok_or(Error::InvalidLength)
    }

    // In Mini, p is the short plaintext tail followed by zero tag
    // bytes. H'(p) XOR H'(0^|p|) cancels the header and delimiter,
    // leaving just the padded plaintext tail times the hash key.
    fn mini_mask(&self, tail: &[u8]) -> Block<W> {
        let mut padded = [0; N];
        padded.split_at_mut(tail.len()).0.copy_from_slice(tail);
        Block::load(&padded).dot(self.kh_prime)
    }

    // Figure 8, Core line 13. Encrypt the seed first, including when
    // the entire tail is shorter than one block. Truncate the output.
    fn elk(&self, data: &mut [u8], z: Block<W>) {
        let mut state = z ^ self.mask;
        for chunk in data.chunks_mut(N) {
            let stream = self.e_prime.encrypt(state).bytes::<N>();
            xor_bytes(chunk, &stream);
            state.advance();
        }
    }

    pub(crate) fn seal(&self, combined: &mut [u8], ad: &[u8]) -> Result<(), Error> {
        let (first, rest) = combined
            .split_first_chunk_mut::<N>()
            .ok_or(Error::InvalidLength)?;
        let mini = rest.len() <= N;
        let tail_len = rest
            .len()
            .checked_sub(self.tag_len)
            .ok_or(Error::InvalidLength)?;
        let (tail, tag) = rest.split_at_mut(tail_len);
        let t = tweak(ad, self.tag_len);
        let p0 = Block::load(first);
        let x = if mini {
            p0 ^ self.kh.hash::<N>(Some(t), &[]) ^ self.mini_mask(tail)
        } else {
            // In Core, p = 0^tau, so both H' terms cancel entirely.
            p0 ^ self.kh.hash::<N>(Some(t), tail)
        };
        let y = self.e.encrypt(x);
        let z = x ^ y;
        let v = self.e_prime.encrypt(z).bytes::<N>();
        if mini {
            let (pad, mac) = v.split_at(tail.len());
            xor_bytes(tail, pad);
            tag.copy_from_slice(mac.split_at(tag.len()).0);
        } else {
            self.elk(tail, z);
            tag.copy_from_slice(v.split_at(tag.len()).0);
        }
        *first = (y ^ self.ciphertext_mask(t, rest, tail_len)).bytes();
        Ok(())
    }

    fn ciphertext_mask(&self, t: Block<W>, rest: &[u8], tail_len: usize) -> Block<W> {
        // Mini treats the entire suffix as c. Core splits it at the tag.
        let offset = if rest.len() <= N { 0 } else { tail_len };
        let (tail, c) = rest.split_at(offset);
        self.kh.hash::<N>(Some(t), tail) ^ self.kh_prime.hash::<N>(None, c)
    }

    pub(crate) fn verify(&self, combined: &[u8], ad: &[u8]) -> Result<Verified<W>, Error> {
        let (first, rest) = combined
            .split_first_chunk::<N>()
            .ok_or(Error::InvalidLength)?;
        let tail_len = rest
            .len()
            .checked_sub(self.tag_len)
            .ok_or(Error::InvalidLength)?;
        let t = tweak(ad, self.tag_len);
        let y = Block::load(first) ^ self.ciphertext_mask(t, rest, tail_len);
        let x = self.e.decrypt(y);
        let z = x ^ y;
        let v = self.e_prime.encrypt(z);
        let (offset, stream) = if rest.len() <= N {
            (tail_len, Stream::Mini(v))
        } else {
            (0, Stream::Core(z))
        };
        let bytes = v.bytes::<N>();
        let expected = bytes.split_at(offset).1.split_at(self.tag_len).0;
        let tag = rest.split_at(tail_len).1;
        if !bool::from(expected.ct_eq(tag)) {
            return Err(Error::Authentication);
        }
        Ok(Verified { x, t, stream })
    }

    pub(crate) fn recover(&self, data: &mut [u8], verified: Verified<W>) -> Result<(), Error> {
        let (first, tail) = data
            .split_first_chunk_mut::<N>()
            .ok_or(Error::InvalidLength)?;
        let Verified { x, t, stream } = verified;
        let p0 = match stream {
            Stream::Mini(v) => {
                xor_bytes(tail, &v.bytes::<N>());
                x ^ self.kh.hash::<N>(Some(t), &[]) ^ self.mini_mask(tail)
            }
            Stream::Core(z) => {
                self.elk(tail, z);
                x ^ self.kh.hash::<N>(Some(t), tail)
            }
        };
        *first = p0.bytes();
        Ok(())
    }
}

fn xor_bytes(dst: &mut [u8], pad: &[u8]) {
    for (byte, mask) in dst.iter_mut().zip(pad) {
        *byte ^= mask;
    }
}
