use core::{error, fmt};

use typenum::Unsigned;

use crate::{
    block::{Block, BlockCipher, BlockSize},
    poly::Poly,
    util::{xor2, xor3, xor_block_into},
    xctr::Xctr,
};

/// An error returned by this API.
#[derive(Copy, Clone, Debug)]
pub enum Error {
    /// The length of an input was invalid.
    ///
    /// For instance, `dst` might be shorter than `src`.
    InvalidLength,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => write!(f, "invalid input length"),
        }
    }
}

impl error::Error for Error {}

/// An instance of HCTR2.
///
/// # ⚠️ Warning
///
/// This is a low-level primitive. Only use it if you know what
/// you are doing. When in doubt, use
/// [`Hctr2Aes128`][crate::Hctr2Aes128] or
/// [`Hctr2Aes256`][crate::Hctr2Aes256] instead.
#[derive(Clone)]
pub struct Hctr2<C, P>
where
    C: Cipher,
    P: Poly<BlockSize = C::BlockSize>,
{
    /// The underlying block cipher.
    cipher: C,
    /// Keyed with Ek(bin(0)).
    poly: P,
    /// Ek(bin(1))
    l: Block<C>,
    /// The length of the provided tweak.
    ///
    /// Cached by `init_tweak_len`.
    tweak_len: Option<usize>,
    /// The cached first block of the hash of the tweak for
    /// |M| % n == 0.
    state0: P::State,
    /// The cached first block of the hash of the tweak for
    /// |M| % n != 0.
    state1: P::State,
}

impl<C, P> Hctr2<C, P>
where
    C: Cipher,
    P: Poly<BlockSize = C::BlockSize>,
{
    const BLOCK_SIZE: usize = <C as BlockSize>::BlockSize::USIZE;

    const MIN_MSG_SIZE: usize = Self::BLOCK_SIZE;

    // 2*|T|_bits + 3 < 2^n  <=>  16*|T|_bytes + 3 <= 2^n - 1  <=>  |T|_bytes <= 2^(n-4) - 1
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "BLOCK_SIZE >= 1 (typenum::NonZero), so n >= 8 and n - 4 >= 4."
    )]
    const MAX_MSG_SIZE: usize = {
        assert!(Self::BLOCK_SIZE > 0);
        match Self::BLOCK_SIZE.checked_mul(8) {
            Some(n) if n - 4 < usize::BITS as usize => (1usize << (n - 4)) - 1,
            _ => usize::MAX,
        }
    };

    const MAX_TWEAK_SIZE: usize = Self::MAX_MSG_SIZE;

    /// Creates an `Hctr2`.
    pub fn new(cipher: C) -> Self {
        let poly = {
            // h ← Ek(bin(0))
            let mut h = Block::<C>::default();
            cipher.encrypt_block_in_place(&mut h);
            let poly = P::new(&h);
            #[cfg(feature = "zeroize")]
            zeroize::Zeroize::zeroize(h.as_mut_slice());
            poly
        };

        // L ← Ek(bin(1))
        #[allow(
            clippy::indexing_slicing,
            reason = "BlockSize is NonZero, so l.len() >= 1."
        )]
        let mut l = {
            let mut l = Block::<C>::default();
            l[0] = 1;
            l
        };
        cipher.encrypt_block_in_place(&mut l);

        Self {
            cipher,
            poly,
            l,
            tweak_len: None,
            state0: P::State::default(),
            state1: P::State::default(),
        }
    }

    /// Encrypts `src` into `dst` using `tweak`.
    ///
    /// Writes `src.len()` bytes into `dst[..src.len()]` and
    /// leaves any trailing bytes in `dst[src.len()..]`
    /// untouched.
    ///
    /// It is an error if `dst` is not at least as long as `src`,
    /// if either are less than one block, or if `src` or `tweak`
    /// exceeds the maximum length.
    pub fn seal(&mut self, dst: &mut [u8], src: &[u8], tweak: &[u8]) -> Result<(), Error> {
        self.hctr2::<true>(dst, src, tweak)
    }

    /// Decrypts `src` into `dst` using `tweak`.
    ///
    /// Writes `src.len()` bytes into `dst[..src.len()]` and
    /// leaves any trailing bytes in `dst[src.len()..]`
    /// untouched.
    ///
    /// It is an error if `dst` is not at least as long as `src`,
    /// if either are less than one block, or if `src` or `tweak`
    /// exceeds the maximum length.
    pub fn open(&mut self, dst: &mut [u8], src: &[u8], tweak: &[u8]) -> Result<(), Error> {
        self.hctr2::<false>(dst, src, tweak)
    }

    #[allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "Lengths are checked upfront and BLOCK_SIZE > 0."
    )]
    fn hctr2<const SEAL: bool>(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        tweak: &[u8],
    ) -> Result<(), Error> {
        if src.len() < Self::MIN_MSG_SIZE
            || src.len() > Self::MAX_MSG_SIZE
            || dst.len() < src.len()
            || tweak.len() > Self::MAX_TWEAK_SIZE
        {
            return Err(Error::InvalidLength);
        }
        let dst = &mut dst[..src.len()];

        // M || N ← P, |M| = n
        let (m, n) = src.split_at(Self::BLOCK_SIZE);

        self.init_tweak_len(tweak);

        if n.len().is_multiple_of(Self::BLOCK_SIZE) {
            self.poly.reset(&self.state0);
        } else {
            self.poly.reset(&self.state1);
        };
        self.poly.update_padded(tweak); // pad(T)

        // Save the state so we can reuse it later.
        let state = self.poly.export();

        // MM ← M ⊕ H_h(T, N)
        let mut t = self.polyhash(n);
        #[allow(unused_mut)]
        let mut mm = xor2::<C>(m, &t);

        // UU ← Ek(MM)
        let mut uu = Block::<C>::default();
        if SEAL {
            self.cipher.encrypt_block(&mut uu, &mm);
        } else {
            self.cipher.decrypt_block(&mut uu, &mm);
        }

        // S ← MM ⊕ UU ⊕ L
        #[allow(unused_mut)]
        let mut s = xor3::<C>(&mm, &uu, &self.l);

        let (u, v) = dst.split_at_mut(Self::BLOCK_SIZE);
        // V ← N ⊕ XCTR_k(S)[0;|N|]
        self.cipher.apply_xctr_keystream(v, n, &s);

        // U ← UU ⊕ Hh(T, V)
        self.poly.reset(&state);
        t = self.polyhash(v);
        xor_block_into::<C>(u, &uu, &t);

        self.poly.reset(&P::State::default());
        #[cfg(feature = "zeroize")]
        {
            zeroize::Zeroize::zeroize(t.as_mut_slice());
            zeroize::Zeroize::zeroize(mm.as_mut_slice());
            zeroize::Zeroize::zeroize(uu.as_mut_slice());
            zeroize::Zeroize::zeroize(s.as_mut_slice());
        }

        Ok(())
    }

    /// Encrypts `data` in-place using `tweak`.
    ///
    /// It is an error if `data` is less than one block or if
    /// `data` or `tweak` exceeds the maximum length.
    pub fn seal_in_place(&mut self, data: &mut [u8], tweak: &[u8]) -> Result<(), Error> {
        self.hctr2_in_place::<true>(data, tweak)
    }

    /// Decrypts `data` in-place using `tweak`.
    ///
    /// It is an error if `data` is less than one block or if
    /// `data` or `tweak` exceeds the maximum length.
    pub fn open_in_place(&mut self, data: &mut [u8], tweak: &[u8]) -> Result<(), Error> {
        self.hctr2_in_place::<false>(data, tweak)
    }

    #[allow(
        clippy::arithmetic_side_effects,
        reason = "BLOCK_SIZE is asserted > 0."
    )]
    fn hctr2_in_place<const SEAL: bool>(
        &mut self,
        data: &mut [u8],
        tweak: &[u8],
    ) -> Result<(), Error> {
        if data.len() < Self::MIN_MSG_SIZE
            || data.len() > Self::MAX_MSG_SIZE
            || tweak.len() > Self::MAX_TWEAK_SIZE
        {
            return Err(Error::InvalidLength);
        }

        // M || N ← P, |M| = n
        let (m, n) = data.split_at_mut(Self::BLOCK_SIZE);

        self.init_tweak_len(tweak);

        if n.len().is_multiple_of(Self::BLOCK_SIZE) {
            self.poly.reset(&self.state0);
        } else {
            self.poly.reset(&self.state1);
        };
        self.poly.update_padded(tweak); // pad(T)

        // Save the state so we can reuse it later.
        let state = self.poly.export();

        // MM ← M ⊕ H_h(T, N)
        let mut t = self.polyhash(n);
        #[allow(unused_mut)]
        let mut mm = xor2::<C>(m, &t);

        // UU ← Ek(MM)
        let mut uu = Block::<C>::default();
        if SEAL {
            self.cipher.encrypt_block(&mut uu, &mm);
        } else {
            self.cipher.decrypt_block(&mut uu, &mm);
        }

        // S ← MM ⊕ UU ⊕ L
        #[allow(unused_mut)]
        let mut s = xor3::<C>(&mm, &uu, &self.l);

        // V ← N ⊕ XCTR_k(S)[0;|N|]
        self.cipher.apply_xctr_keystream_in_place(n, &s);

        // U ← UU ⊕ Hh(T, V)
        self.poly.reset(&state);
        t = self.polyhash(n);
        xor_block_into::<C>(m, &uu, &t);

        self.poly.reset(&P::State::default());
        #[cfg(feature = "zeroize")]
        {
            zeroize::Zeroize::zeroize(t.as_mut_slice());
            zeroize::Zeroize::zeroize(mm.as_mut_slice());
            zeroize::Zeroize::zeroize(uu.as_mut_slice());
            zeroize::Zeroize::zeroize(s.as_mut_slice());
        }

        Ok(())
    }

    /// Hash a message.
    fn polyhash(&mut self, m: &[u8]) -> Block<P> {
        // H_h(T, M) is defined as
        //
        // If n divides |M|:
        //    POLYVAL(h, bin(2*|T| + 2) || pad(T) || M)
        // else:
        //    POLYVAL(h, bin(2*|T| + 3) || pad(T) || pad(M || 1))
        //
        // Here, `self.poly` is initialized with either
        //
        //    POLYVAL(h, bin(2*|T| + 2) || pad(T))
        //    POLYVAL(h, bin(2*|T| + 3) || pad(T))
        //
        // So, write M or pad(M || 1) accordingly.
        let (head, tail) = Block::<P>::chunks_from_slice(m);
        if !head.is_empty() {
            self.poly.update(head);
        }
        if !tail.is_empty() {
            #[allow(
                unused_mut,
                clippy::indexing_slicing,
                reason = "The compiler can prove the slice is in bounds; mut used under zeroize."
            )]
            let mut block = {
                let mut block = Block::<C>::default();
                block[..tail.len()].copy_from_slice(tail);
                block[tail.len()] = 1;
                block
            };
            self.poly.update(core::slice::from_ref(&block));
            #[cfg(feature = "zeroize")]
            zeroize::Zeroize::zeroize(block.as_mut_slice());
        }
        self.poly.tag()
    }

    fn init_tweak_len(&mut self, tweak: &[u8]) {
        if self.tweak_len.is_some_and(|n| n == tweak.len()) {
            // Fast path. We've already initialized `state0` and
            // `state1` with this tweak length.
            return;
        }

        // The first block in the hash of the tweak is the same
        // so long as the length of the tweak is the same, so
        // cache it. Compute both into locals before mutating
        // `self` so a panic cannot leave `tweak_len` out of sync.

        self.poly.reset(&P::State::default());
        self.poly.update(&[initial_state::<C>(tweak, false)]);
        let state0 = self.poly.export();

        self.poly.reset(&P::State::default());
        self.poly.update(&[initial_state::<C>(tweak, true)]);
        let state1 = self.poly.export();

        self.state0 = state0;
        self.state1 = state1;
        self.tweak_len = Some(tweak.len());
    }
}

#[cfg(feature = "zeroize")]
impl<C, P> Drop for Hctr2<C, P>
where
    C: Cipher,
    P: Poly<BlockSize = C::BlockSize>,
{
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(self.l.as_mut_slice());
        self.tweak_len = None;
        self.poly.reset(&P::State::default());
    }
}

#[cfg(feature = "zeroize")]
#[cfg_attr(docsrs, doc(cfg(feature = "zeroize")))]
impl<C, P> zeroize::ZeroizeOnDrop for Hctr2<C, P>
where
    C: Cipher + zeroize::ZeroizeOnDrop,
    P: Poly<BlockSize = C::BlockSize> + zeroize::ZeroizeOnDrop,
    P::State: zeroize::ZeroizeOnDrop,
{
}

impl<C, P> fmt::Debug for Hctr2<C, P>
where
    C: Cipher,
    P: Poly<BlockSize = C::BlockSize>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hctr2").finish_non_exhaustive()
    }
}

/// Computes the initial block written to `poly`.
///
/// `odd` is true for |M| % n != 0.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "u128 cannot overflow for any valid usize tweak length, and n <= l.len()."
)]
fn initial_state<S: BlockSize>(tweak: &[u8], odd: bool) -> Block<S> {
    // M = the input to the hash.
    // n = the block size of the hash.
    //
    // If n divides |M|:
    //    POLYVAL(h, bin(2*|T| + 2) || pad(T) || M)
    // else:
    //    POLYVAL(h, bin(2*|T| + 3) || pad(T) || pad(M || 1))
    let t = (tweak.len() as u128) * 16 + 2 + u128::from(odd);
    let bytes = t.to_le_bytes();
    let mut l = Block::<S>::default();
    let n = core::cmp::min(bytes.len(), l.len());
    debug_assert!(bytes[n..].iter().all(|&b| b == 0));
    l[..n].copy_from_slice(&bytes[..n]);
    l
}

/// A block cipher that can also perform XCTR stream encryption.
///
/// # ⚠️ Warning
///
/// This is a low-level primitive. Only use it if you know what
/// you are doing.
pub trait Cipher: BlockCipher {
    /// XORs each byte in `src` with the corresponding byte from
    /// the XCTR keystream and writes the resulting byte to
    /// `dst`.
    ///
    /// # Panics
    ///
    /// This method panics if `dst` and `src` do not have the
    /// same length.
    fn apply_xctr_keystream(&self, dst: &mut [u8], src: &[u8], nonce: &Block<Self>) {
        Xctr::new(&self, nonce).apply_keystream(dst, src)
    }

    /// XORs each byte in `data` with the corresponding byte from
    /// the XCTR keystream in place.
    fn apply_xctr_keystream_in_place(&self, data: &mut [u8], nonce: &Block<Self>) {
        Xctr::new(&self, nonce).apply_keystream_in_place(data)
    }
}
