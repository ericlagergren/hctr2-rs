//! x86/x86_64 AES-NI implementation.

#![cfg(all(
    not(feature = "soft"),
    any(target_arch = "x86", target_arch = "x86_64"),
    target_feature = "sse2",
))]

use core::{array, slice};

use cfg_if::cfg_if;
use typenum::{U16, U8};

use crate::{
    block::{Block, BlockBackend, BlockSize, Blocks, ByRef, Stride},
    util::{xor_block_into, xor_in_place},
};

cfg_if! {
    if #[cfg(target_arch = "x86")] {
        use core::arch::x86 as arch;
    } else {
        use core::arch::x86_64 as arch;
    }
}
use arch::{
    __m128i, _mm_aesdec_si128, _mm_aesdeclast_si128, _mm_aesenc_si128, _mm_aesenclast_si128,
    _mm_aesimc_si128, _mm_cvtsi128_si32, _mm_loadu_si128, _mm_set1_epi32, _mm_set_epi64x,
    _mm_setzero_si128, _mm_storeu_si128, _mm_xor_si128,
};

const fn check_sizes<const K: usize, const N: usize>() {
    const { assert!((K == 16 && N == 11) || (K == 24 && N == 13) || (K == 32 && N == 15)) }
}

// NB: `aes` implies `sse2`.
cpufeatures::new!(have_aes, "aes");

pub fn supported() -> bool {
    have_aes::get()
}

pub(super) type Aes128 = Aes<16, 11>;
pub(super) type Aes192 = Aes<24, 13>;
pub(super) type Aes256 = Aes<32, 15>;

/// - `K`: key size in bytes.
/// - `N`: number of round keys.
#[derive(Clone)]
pub(super) struct Aes<const K: usize, const N: usize> {
    enc: AesEnc<K, N>,
    dec: AesDec<K, N>,
}

impl<const K: usize, const N: usize> Aes<K, N> {
    /// # Safety
    ///
    /// The SSE2 and AES-NI architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "sse2,aes")]
    pub unsafe fn new(key: &[u8; K]) -> Self {
        const { check_sizes::<K, N>() }

        // SAFETY: Caller guarantees SSE2 and AES-NI are enabled.
        let enc = unsafe { AesEnc::<K, N>::new(key) };
        // SAFETY: Caller guarantees SSE2 and AES-NI are enabled.
        let dec = unsafe { AesDec::<K, N>::from_enc(&enc) };
        Self { enc, dec }
    }

    pub fn get_enc_backend(&self) -> ByRef<'_, AesEnc<K, N>> {
        const { check_sizes::<K, N>() }

        ByRef(&self.enc)
    }

    pub fn get_dec_backend(&self) -> ByRef<'_, AesDec<K, N>> {
        const { check_sizes::<K, N>() }

        ByRef(&self.dec)
    }
}

/// - `K`: key size in bytes.
/// - `N`: number of round keys.
#[derive(Clone)]
#[repr(transparent)]
pub(super) struct AesEnc<const K: usize, const N: usize> {
    keys: [__m128i; N],
}

impl<const K: usize, const N: usize> AesEnc<K, N> {
    /// # Safety
    ///
    /// The SSE2 and AES-NI architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "sse2,aes")]
    unsafe fn new(key: &[u8; K]) -> Self {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        // SAFETY: `expand_key` requires the `sse2` and `aes`
        // target features, which we have.
        let keys = unsafe { expand_key(key) };
        Self { keys }
    }

    /// # Safety
    ///
    /// The SSE2 and AES-NI architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "sse2,aes")]
    unsafe fn encrypt_block(&self, dst: &mut Block<Self>, src: &Block<Self>) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        // SAFETY: `src` is a 16-byte block valid for unaligned reads.
        let mut block = [unsafe { _mm_loadu_si128(src.as_ptr().cast()) }];
        // SAFETY: Caller guarantees SSE2 and AES-NI are enabled.
        unsafe { encrypt_blocks(&self.keys, &mut block) };
        // SAFETY: `dst` is a 16-byte block valid for unaligned writes.
        unsafe { _mm_storeu_si128(dst.as_mut_ptr().cast(), block[0]) };
    }

    /// # Safety
    ///
    /// The SSE2 and AES-NI architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "sse2,aes")]
    unsafe fn encrypt_block_in_place(&self, data: &mut Block<Self>) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        // SAFETY: `data` is a 16-byte block valid for unaligned reads.
        let mut block = [unsafe { _mm_loadu_si128(data.as_ptr().cast()) }];
        // SAFETY: Caller guarantees SSE2 and AES-NI are enabled.
        unsafe { encrypt_blocks(&self.keys, &mut block) };
        // SAFETY: `data` is a 16-byte block valid for unaligned writes.
        unsafe { _mm_storeu_si128(data.as_mut_ptr().cast(), block[0]) };
    }

    /// # Safety
    ///
    /// The SSE2 and AES-NI architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "sse2,aes")]
    unsafe fn encrypt_blocks(&self, dst: &mut [Block<Self>], src: &[Block<Self>]) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        const STRIDE: usize = 8;
        let (dst_chunks, dst_rem) = dst.as_chunks_mut::<STRIDE>();
        let (src_chunks, src_rem) = src.as_chunks::<STRIDE>();
        let mut blocks: [__m128i; STRIDE] = array::from_fn(|_| _mm_setzero_si128());
        for (dst, src) in dst_chunks.iter_mut().zip(src_chunks) {
            for (block, src) in blocks.iter_mut().zip(src) {
                // SAFETY: `src` is a 16-byte block valid for unaligned reads.
                *block = unsafe { _mm_loadu_si128(src.as_ptr().cast()) };
            }

            // SAFETY: Caller guarantees SSE2 and AES-NI are enabled.
            unsafe { encrypt_blocks(&self.keys, &mut blocks) };

            for (dst, src) in dst.iter_mut().zip(blocks) {
                // SAFETY: `dst` is a 16-byte block valid for unaligned writes.
                unsafe { _mm_storeu_si128(dst.as_mut_ptr().cast(), src) };
            }
        }

        for (dst, src) in dst_rem.iter_mut().zip(src_rem) {
            // SAFETY: `src` is a 16-byte block valid for unaligned reads.
            let mut block = [unsafe { _mm_loadu_si128(src.as_ptr().cast()) }];
            // SAFETY: Caller guarantees SSE2 and AES-NI are enabled.
            unsafe { encrypt_blocks(&self.keys, &mut block) };
            // SAFETY: `dst` is a 16-byte block valid for unaligned writes.
            unsafe { _mm_storeu_si128(dst.as_mut_ptr().cast(), block[0]) };
        }
    }

    /// # Safety
    ///
    /// The SSE2 and AES-NI architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "sse2,aes")]
    unsafe fn encrypt_blocks_in_place(&self, blocks: &mut [Block<Self>]) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        const STRIDE: usize = 8;
        let (chunks, rem) = blocks.as_chunks_mut::<STRIDE>();
        let mut state: [__m128i; STRIDE] = array::from_fn(|_| _mm_setzero_si128());
        for chunk in chunks {
            for (dst, src) in state.iter_mut().zip(chunk.iter()) {
                // SAFETY: `src` is a 16-byte block valid for unaligned reads.
                *dst = unsafe { _mm_loadu_si128(src.as_ptr().cast()) };
            }

            // SAFETY: Caller guarantees SSE2 and AES-NI are enabled.
            unsafe { encrypt_blocks(&self.keys, &mut state) };

            for (dst, src) in chunk.iter_mut().zip(state) {
                // SAFETY: `dst` is a 16-byte block valid for unaligned writes.
                unsafe { _mm_storeu_si128(dst.as_mut_ptr().cast(), src) };
            }
        }

        for chunk in rem {
            // SAFETY: `chunk` is a 16-byte block valid for unaligned reads.
            let mut block = [unsafe { _mm_loadu_si128(chunk.as_ptr().cast()) }];
            // SAFETY: Caller guarantees SSE2 and AES-NI are enabled.
            unsafe { encrypt_blocks(&self.keys, &mut block) };
            // SAFETY: `chunk` is a 16-byte block valid for unaligned writes.
            unsafe { _mm_storeu_si128(chunk.as_mut_ptr().cast(), block[0]) };
        }
    }

    /// # Safety
    ///
    /// The SSE2 and AES-NI architectural features must be enabled.
    #[inline]
    #[target_feature(enable = "sse2,aes")]
    #[allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "STRIDE is 8, N is 11/13/15, and counter fits in u64."
    )]
    pub unsafe fn apply_xctr_keystream(&self, dst: &mut [u8], src: &[u8], nonce: &Block<Self>) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());
        assert_eq!(dst.len(), src.len());

        let mut idx = 1u64;
        // SAFETY: `nonce` is a 16-byte block valid for unaligned reads.
        let nonce = unsafe { _mm_loadu_si128(nonce.as_ptr().cast()) };
        // Fuse the initial AddRoundKey(keys[0]) with the nonce XOR.
        let nonce_k0 = _mm_xor_si128(nonce, self.keys[0]);
        let middle = &self.keys[1..N - 1];
        let last_rk = self.keys[N - 1];

        let (dst_chunks, dst_blocks, dst_tail) = {
            let (dst_head, dst_tail) = Block::<Self>::chunks_from_slice_mut(dst);
            let (dst_chunks, dst_blocks) = Blocks::<Self>::chunks_from_slice_mut(dst_head);
            (dst_chunks, dst_blocks, dst_tail)
        };
        let (src_chunks, src_blocks, src_tail) = {
            let (src_head, src_tail) = Block::<Self>::chunks_from_slice(src);
            let (src_chunks, src_blocks) = Blocks::<Self>::chunks_from_slice(src_head);
            (src_chunks, src_blocks, src_tail)
        };

        // Handle 8 blocks at a time.
        const STRIDE: usize = 8;
        let mut vctr: [__m128i; STRIDE] = array::from_fn(|_| _mm_setzero_si128());
        for (dst, src) in dst_chunks.iter_mut().zip(src_chunks) {
            for (i, ctr) in vctr.iter_mut().enumerate() {
                let c = _mm_set_epi64x(0, (idx + i as u64).cast_signed());
                *ctr = _mm_xor_si128(c, nonce_k0);
            }

            for &rk in middle {
                for block in &mut vctr {
                    *block = _mm_aesenc_si128(*block, rk);
                }
            }
            for ((dst, block), src) in dst.iter_mut().zip(vctr).zip(src.iter()) {
                let ks = _mm_aesenclast_si128(block, last_rk);
                // SAFETY: `src` is a 16-byte block valid for unaligned reads.
                let pt = unsafe { _mm_loadu_si128(src.as_ptr().cast()) };
                // SAFETY: `dst` is a 16-byte block valid for unaligned writes.
                unsafe { _mm_storeu_si128(dst.as_mut_ptr().cast(), _mm_xor_si128(ks, pt)) };
            }

            idx += STRIDE as u64;
        }

        // Handle single blocks.
        for (dst, src) in dst_blocks.iter_mut().zip(src_blocks) {
            let mut ctr = _mm_xor_si128(_mm_set_epi64x(0, idx.cast_signed()), nonce_k0);
            for &rk in middle {
                ctr = _mm_aesenc_si128(ctr, rk);
            }
            let ks = _mm_aesenclast_si128(ctr, last_rk);
            // SAFETY: `src` is a 16-byte block valid for unaligned reads.
            let pt = unsafe { _mm_loadu_si128(src.as_ptr().cast()) };
            // SAFETY: `dst` is a 16-byte block valid for unaligned writes.
            unsafe { _mm_storeu_si128(dst.as_mut_ptr().cast(), _mm_xor_si128(ks, pt)) };

            idx += 1;
        }

        if !dst_tail.is_empty() {
            let mut ctr = _mm_xor_si128(_mm_set_epi64x(0, idx.cast_signed()), nonce_k0);
            for &rk in middle {
                ctr = _mm_aesenc_si128(ctr, rk);
            }
            let ks = _mm_aesenclast_si128(ctr, last_rk);

            let mut tmp = Block::<Self>::default();
            // SAFETY: `tmp` is a 16-byte block valid for unaligned writes.
            unsafe { _mm_storeu_si128(tmp.as_mut_ptr().cast(), ks) };
            xor_block_into::<Self>(dst_tail, src_tail, &tmp);
            #[cfg(feature = "zeroize")]
            zeroize::Zeroize::zeroize(tmp.as_mut_slice());
        }
    }

    /// # Safety
    ///
    /// The SSE2 and AES-NI architectural features must be enabled.
    #[inline]
    #[target_feature(enable = "sse2,aes")]
    #[allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "STRIDE is 8, N is 11/13/15, and counter fits in u64."
    )]
    pub unsafe fn apply_xctr_keystream_in_place(&self, data: &mut [u8], nonce: &Block<Self>) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        let mut idx = 1u64;
        // SAFETY: `nonce` is a 16-byte block valid for unaligned reads.
        let nonce = unsafe { _mm_loadu_si128(nonce.as_ptr().cast()) };
        let nonce_k0 = _mm_xor_si128(nonce, self.keys[0]);
        let middle = &self.keys[1..N - 1];
        let last_rk = self.keys[N - 1];

        let (chunks, blocks, tail) = {
            let (head, tail) = Block::<Self>::chunks_from_slice_mut(data);
            let (chunks, blocks) = Blocks::<Self>::chunks_from_slice_mut(head);
            (chunks, blocks, tail)
        };

        // Handle 8 blocks at a time.
        const STRIDE: usize = 8;
        let mut vctr: [__m128i; STRIDE] = array::from_fn(|_| _mm_setzero_si128());
        for chunk in chunks {
            for (i, ctr) in vctr.iter_mut().enumerate() {
                let c = _mm_set_epi64x(0, (idx + i as u64).cast_signed());
                *ctr = _mm_xor_si128(c, nonce_k0);
            }

            for &rk in middle {
                for block in &mut vctr {
                    *block = _mm_aesenc_si128(*block, rk);
                }
            }
            for (dst, block) in chunk.iter_mut().zip(vctr) {
                let ks = _mm_aesenclast_si128(block, last_rk);
                // SAFETY: `dst` is a 16-byte block valid for unaligned reads.
                let pt = unsafe { _mm_loadu_si128(dst.as_ptr().cast()) };
                // SAFETY: `dst` is a 16-byte block valid for unaligned writes.
                unsafe { _mm_storeu_si128(dst.as_mut_ptr().cast(), _mm_xor_si128(ks, pt)) };
            }

            idx += STRIDE as u64;
        }

        // Handle single blocks.
        for block in blocks {
            let mut ctr = _mm_xor_si128(_mm_set_epi64x(0, idx.cast_signed()), nonce_k0);
            for &rk in middle {
                ctr = _mm_aesenc_si128(ctr, rk);
            }
            let ks = _mm_aesenclast_si128(ctr, last_rk);
            // SAFETY: `block` is a 16-byte block valid for unaligned reads.
            let pt = unsafe { _mm_loadu_si128(block.as_ptr().cast()) };
            // SAFETY: `block` is a 16-byte block valid for unaligned writes.
            unsafe { _mm_storeu_si128(block.as_mut_ptr().cast(), _mm_xor_si128(ks, pt)) };

            idx += 1;
        }

        if !tail.is_empty() {
            let mut ctr = _mm_xor_si128(_mm_set_epi64x(0, idx.cast_signed()), nonce_k0);
            for &rk in middle {
                ctr = _mm_aesenc_si128(ctr, rk);
            }
            let ks = _mm_aesenclast_si128(ctr, last_rk);

            let mut tmp = Block::<Self>::default();
            // SAFETY: `tmp` is a 16-byte block valid for unaligned writes.
            unsafe { _mm_storeu_si128(tmp.as_mut_ptr().cast(), ks) };
            xor_in_place(tail, &tmp);
            #[cfg(feature = "zeroize")]
            zeroize::Zeroize::zeroize(tmp.as_mut_slice());
        }
    }
}

impl<const K: usize, const N: usize> Stride for AesEnc<K, N> {
    type Stride = U8;
}

impl<const K: usize, const N: usize> BlockSize for AesEnc<K, N> {
    type BlockSize = U16;
}

impl<const K: usize, const N: usize> BlockBackend for AesEnc<K, N> {
    #[inline(always)]
    fn proc_block(&self, dst: &mut Block<Self>, src: &Block<Self>) {
        const { check_sizes::<K, N>() }
        assert!(supported());

        // SAFETY: We've asserted that we have AES-NI support.
        unsafe { self.encrypt_block(dst, src) }
    }

    #[inline(always)]
    fn proc_block_in_place(&self, block: &mut Block<Self>) {
        const { check_sizes::<K, N>() }
        assert!(supported());

        // SAFETY: We've asserted that we have AES-NI support.
        unsafe { self.encrypt_block_in_place(block) }
    }

    #[inline(always)]
    fn proc_blocks(&self, dst: &mut Blocks<Self>, src: &Blocks<Self>) {
        const { check_sizes::<K, N>() }
        assert!(supported());

        // SAFETY: We've asserted that we have AES-NI support.
        unsafe { self.encrypt_blocks(dst, src) }
    }

    #[inline(always)]
    fn proc_blocks_in_place(&self, blocks: &mut Blocks<Self>) {
        const { check_sizes::<K, N>() }
        assert!(supported());

        // SAFETY: We've asserted that we have AES-NI support.
        unsafe { self.encrypt_blocks_in_place(blocks) }
    }
}

#[cfg(feature = "zeroize")]
impl<const K: usize, const N: usize> zeroize::ZeroizeOnDrop for AesEnc<K, N> {}

#[cfg(feature = "zeroize")]
impl<const K: usize, const N: usize> Drop for AesEnc<K, N> {
    fn drop(&mut self) {
        const { check_sizes::<K, N>() }

        zeroize::Zeroize::zeroize(&mut self.keys);
    }
}

#[inline]
#[target_feature(enable = "sse2,aes")]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "N is 11, 13, or 15 per check_sizes."
)]
unsafe fn encrypt_blocks<const N: usize, const B: usize>(
    keys: &[__m128i; N],
    blocks: &mut [__m128i; B],
) {
    let first = keys[0];
    let middle = &keys[1..N - 1];
    let last = keys[N - 1];

    for block in blocks.iter_mut() {
        *block = _mm_xor_si128(*block, first);
    }
    for &rk in middle {
        for block in blocks.iter_mut() {
            *block = _mm_aesenc_si128(*block, rk);
        }
    }
    for block in blocks.iter_mut() {
        *block = _mm_aesenclast_si128(*block, last);
    }
}

#[inline]
#[target_feature(enable = "sse2,aes")]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "N is 11, 13, or 15 per check_sizes."
)]
unsafe fn decrypt_blocks<const N: usize, const B: usize>(
    keys: &[__m128i; N],
    blocks: &mut [__m128i; B],
) {
    let first = keys[0];
    let middle = &keys[1..N - 1];
    let last = keys[N - 1];

    for block in blocks.iter_mut() {
        *block = _mm_xor_si128(*block, first);
    }
    for &rk in middle {
        for block in blocks.iter_mut() {
            *block = _mm_aesdec_si128(*block, rk);
        }
    }
    for block in blocks.iter_mut() {
        *block = _mm_aesdeclast_si128(*block, last);
    }
}

/// - `K`: key size in bytes.
/// - `N`: number of round keys.
#[derive(Clone)]
#[repr(transparent)]
pub(super) struct AesDec<const K: usize, const N: usize> {
    keys: [__m128i; N],
}

impl<const K: usize, const N: usize> AesDec<K, N> {
    /// # Safety
    ///
    /// The SSE2 and AES-NI architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "sse2,aes")]
    unsafe fn from_enc(enc: &AesEnc<K, N>) -> Self {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        // SAFETY: `invert_enc_keys` requires the `sse2` and
        // `aes` target features, which we have.
        let keys = unsafe { invert_enc_keys(&enc.keys) };
        Self { keys }
    }

    /// # Safety
    ///
    /// The SSE2 and AES-NI architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "sse2,aes")]
    unsafe fn decrypt_block(&self, dst: &mut Block<Self>, src: &Block<Self>) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        // SAFETY: `src` is a 16-byte block valid for unaligned reads.
        let mut block = [unsafe { _mm_loadu_si128(src.as_ptr().cast()) }];
        // SAFETY: Caller guarantees SSE2 and AES-NI are enabled.
        unsafe { decrypt_blocks(&self.keys, &mut block) };
        // SAFETY: `dst` is a 16-byte block valid for unaligned writes.
        unsafe { _mm_storeu_si128(dst.as_mut_ptr().cast(), block[0]) };
    }

    /// # Safety
    ///
    /// The SSE2 and AES-NI architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "sse2,aes")]
    unsafe fn decrypt_block_in_place(&self, data: &mut Block<Self>) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        // SAFETY: `data` is a 16-byte block valid for unaligned reads.
        let mut block = [unsafe { _mm_loadu_si128(data.as_ptr().cast()) }];
        // SAFETY: Caller guarantees SSE2 and AES-NI are enabled.
        unsafe { decrypt_blocks(&self.keys, &mut block) };
        // SAFETY: `data` is a 16-byte block valid for unaligned writes.
        unsafe { _mm_storeu_si128(data.as_mut_ptr().cast(), block[0]) };
    }

    /// # Safety
    ///
    /// The SSE2 and AES-NI architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "sse2,aes")]
    unsafe fn decrypt_blocks(&self, dst: &mut [Block<Self>], src: &[Block<Self>]) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        const STRIDE: usize = 8;
        let (dst_chunks, dst_rem) = dst.as_chunks_mut::<STRIDE>();
        let (src_chunks, src_rem) = src.as_chunks::<STRIDE>();
        let mut blocks: [__m128i; STRIDE] = array::from_fn(|_| _mm_setzero_si128());
        for (dst, src) in dst_chunks.iter_mut().zip(src_chunks) {
            for (block, src) in blocks.iter_mut().zip(src) {
                // SAFETY: `src` is a 16-byte block valid for unaligned reads.
                *block = unsafe { _mm_loadu_si128(src.as_ptr().cast()) };
            }

            // SAFETY: Caller guarantees SSE2 and AES-NI are enabled.
            unsafe { decrypt_blocks(&self.keys, &mut blocks) };

            for (dst, src) in dst.iter_mut().zip(blocks) {
                // SAFETY: `dst` is a 16-byte block valid for unaligned writes.
                unsafe { _mm_storeu_si128(dst.as_mut_ptr().cast(), src) };
            }
        }

        for (dst, src) in dst_rem.iter_mut().zip(src_rem) {
            // SAFETY: `src` is a 16-byte block valid for unaligned reads.
            let mut block = [unsafe { _mm_loadu_si128(src.as_ptr().cast()) }];
            // SAFETY: Caller guarantees SSE2 and AES-NI are enabled.
            unsafe { decrypt_blocks(&self.keys, &mut block) };
            // SAFETY: `dst` is a 16-byte block valid for unaligned writes.
            unsafe { _mm_storeu_si128(dst.as_mut_ptr().cast(), block[0]) };
        }
    }

    /// # Safety
    ///
    /// The SSE2 and AES-NI architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "sse2,aes")]
    unsafe fn decrypt_blocks_in_place(&self, blocks: &mut [Block<Self>]) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        const STRIDE: usize = 8;
        let (chunks, rem) = blocks.as_chunks_mut::<STRIDE>();
        let mut state: [__m128i; STRIDE] = array::from_fn(|_| _mm_setzero_si128());
        for chunk in chunks {
            for (dst, src) in state.iter_mut().zip(chunk.iter()) {
                // SAFETY: `src` is a 16-byte block valid for unaligned reads.
                *dst = unsafe { _mm_loadu_si128(src.as_ptr().cast()) };
            }

            // SAFETY: Caller guarantees SSE2 and AES-NI are enabled.
            unsafe { decrypt_blocks(&self.keys, &mut state) };

            for (dst, src) in chunk.iter_mut().zip(state) {
                // SAFETY: `dst` is a 16-byte block valid for unaligned writes.
                unsafe { _mm_storeu_si128(dst.as_mut_ptr().cast(), src) };
            }
        }

        for chunk in rem {
            // SAFETY: `chunk` is a 16-byte block valid for unaligned reads.
            let mut block = [unsafe { _mm_loadu_si128(chunk.as_ptr().cast()) }];
            // SAFETY: Caller guarantees SSE2 and AES-NI are enabled.
            unsafe { decrypt_blocks(&self.keys, &mut block) };
            // SAFETY: `chunk` is a 16-byte block valid for unaligned writes.
            unsafe { _mm_storeu_si128(chunk.as_mut_ptr().cast(), block[0]) };
        }
    }
}

impl<const K: usize, const N: usize> Stride for AesDec<K, N> {
    type Stride = U8;
}

impl<const K: usize, const N: usize> BlockSize for AesDec<K, N> {
    type BlockSize = U16;
}

impl<const K: usize, const N: usize> BlockBackend for AesDec<K, N> {
    #[inline(always)]
    fn proc_block(&self, dst: &mut Block<Self>, src: &Block<Self>) {
        const { check_sizes::<K, N>() }
        assert!(supported());

        // SAFETY: We've asserted that we have AES-NI support.
        unsafe { self.decrypt_block(dst, src) }
    }

    #[inline(always)]
    fn proc_block_in_place(&self, block: &mut Block<Self>) {
        const { check_sizes::<K, N>() }
        assert!(supported());

        // SAFETY: We've asserted that we have AES-NI support.
        unsafe { self.decrypt_block_in_place(block) }
    }

    #[inline(always)]
    fn proc_blocks(&self, dst: &mut Blocks<Self>, src: &Blocks<Self>) {
        const { check_sizes::<K, N>() }
        assert!(supported());

        // SAFETY: We've asserted that we have AES-NI support.
        unsafe { self.decrypt_blocks(dst, src) }
    }

    #[inline(always)]
    fn proc_blocks_in_place(&self, blocks: &mut Blocks<Self>) {
        const { check_sizes::<K, N>() }
        assert!(supported());

        // SAFETY: We've asserted that we have AES-NI support.
        unsafe { self.decrypt_blocks_in_place(blocks) }
    }
}

#[cfg(feature = "zeroize")]
impl<const K: usize, const N: usize> zeroize::ZeroizeOnDrop for AesDec<K, N> {}

#[cfg(feature = "zeroize")]
impl<const K: usize, const N: usize> Drop for AesDec<K, N> {
    fn drop(&mut self) {
        const { check_sizes::<K, N>() }

        zeroize::Zeroize::zeroize(&mut self.keys);
    }
}

const ROUND_CONSTS: [u32; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// AES key expansion.
///
/// - `K`: The length of the key in bytes.
/// - `N`: The length of the expanded key in 128-bit words.
///
/// # Safety
///
/// The SSE2 and AES-NI architectural features must be enabled.
#[inline]
#[target_feature(enable = "sse2,aes")]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "K and N are validated by check_sizes."
)]
unsafe fn expand_key<const K: usize, const N: usize>(key: &[u8; K]) -> [__m128i; N] {
    const { check_sizes::<K, N>() }
    debug_assert!(supported());

    let mut keys = array::from_fn(|_| _mm_setzero_si128());

    const {
        assert!(align_of::<__m128i>() >= align_of::<u32>());
        assert!(size_of::<__m128i>() == size_of::<u32>() * 4);
    }
    // SAFETY:
    // - The slice is a different view into `keys`, so it is
    //   valid for reads and writes.
    // - `__m128i` is 4 times as large as `u32`, so the length
    //   of the slice is correct.
    // - `__m128i` has greater alignment than `u32`.
    let w = unsafe { slice::from_raw_parts_mut(keys.as_mut_ptr().cast::<u32>(), keys.len() * 4) };
    let (key_chunks, _) = key.as_chunks::<4>();
    for (dst, chunk) in w.iter_mut().zip(key_chunks) {
        *dst = u32::from_ne_bytes(*chunk);
    }
    let nk = key.len() / 4;
    let mut i = nk;
    while i < w.len() {
        let mut temp = w[i - 1];
        if i.is_multiple_of(nk) {
            // SAFETY: Caller guarantees SSE2 and AES-NI are enabled.
            temp = unsafe { sub_word(temp.rotate_right(8)) } ^ ROUND_CONSTS[i / nk - 1];
        } else if nk > 6 && i % nk == 4 {
            // SAFETY: Caller guarantees SSE2 and AES-NI are enabled.
            temp = unsafe { sub_word(temp) };
        }
        w[i] = w[i - nk] ^ temp;
        i += 1;
    }

    keys
}

/// Invert AES round keys for decryption.
///
/// # Safety
///
/// The SSE2 and AES-NI architectural features must be enabled.
#[inline]
#[target_feature(enable = "sse2,aes")]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "N is 11, 13, or 15 and i < N."
)]
unsafe fn invert_enc_keys<const N: usize>(keys: &[__m128i; N]) -> [__m128i; N] {
    const { assert!(N == 11 || N == 13 || N == 15) }
    debug_assert!(supported());

    array::from_fn(|i| {
        if i == 0 {
            keys[N - 1]
        } else if i < N - 1 {
            _mm_aesimc_si128(keys[N - 1 - i])
        } else {
            keys[0]
        }
    })
}

/// Applies the AES S-box to each byte in `w0`.
///
/// # Safety
///
/// The SSE2 and AES-NI architectural features must be enabled.
#[inline]
#[target_feature(enable = "sse2,aes")]
unsafe fn sub_word(w0: u32) -> u32 {
    // Broadcast `w0` to all 4 columns so ShiftRows is a no-op.
    let w = _mm_set1_epi32(w0.cast_signed());
    // enc = ShiftRows(SubBytes(w)) ^ 0 = [S(w0), S(w0), S(w0), S(w0)]
    let enc = _mm_aesenclast_si128(w, _mm_setzero_si128());
    _mm_cvtsi128_si32(enc).cast_unsigned()
}

#[cfg(test)]
mod tests {
    use super::*;

    type AesEnc128 = AesEnc<16, 11>;
    type AesEnc192 = AesEnc<24, 13>;
    type AesEnc256 = AesEnc<32, 15>;

    type AesDec128 = AesDec<16, 11>;
    type AesDec192 = AesDec<24, 13>;
    type AesDec256 = AesDec<32, 15>;

    impl<const K: usize, const N: usize> AesEnc<K, N> {
        fn round_keys(&self) -> Vec<u32> {
            self.keys
                .iter()
                .flat_map(|k| {
                    let mut w = [0u32; 4];
                    // SAFETY: `w` is 16 bytes valid for unaligned writes.
                    unsafe {
                        _mm_storeu_si128(w.as_mut_ptr().cast(), *k);
                    }
                    w.map(u32::to_be)
                })
                .collect()
        }
    }

    impl<const K: usize, const N: usize> AesDec<K, N> {
        fn round_keys(&self) -> Vec<u32> {
            self.keys
                .iter()
                .flat_map(|k| {
                    let mut w = [0u32; 4];
                    // SAFETY: `w` is 16 bytes valid for unaligned writes.
                    unsafe {
                        _mm_storeu_si128(w.as_mut_ptr().cast(), *k);
                    }
                    w.map(u32::to_be)
                })
                .collect()
        }
    }

    #[test]
    fn test_expand_key_aes128() {
        if !supported() {
            return;
        }

        const KEY: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        const ENC_WANT: &[u32] = &[
            0x2b7e1516, 0x28aed2a6, 0xabf71588, 0x09cf4f3c, 0xa0fafe17, 0x88542cb1, 0x23a33939,
            0x2a6c7605, 0xf2c295f2, 0x7a96b943, 0x5935807a, 0x7359f67f, 0x3d80477d, 0x4716fe3e,
            0x1e237e44, 0x6d7a883b, 0xef44a541, 0xa8525b7f, 0xb671253b, 0xdb0bad00, 0xd4d1c6f8,
            0x7c839d87, 0xcaf2b8bc, 0x11f915bc, 0x6d88a37a, 0x110b3efd, 0xdbf98641, 0xca0093fd,
            0x4e54f70e, 0x5f5fc9f3, 0x84a64fb2, 0x4ea6dc4f, 0xead27321, 0xb58dbad2, 0x312bf560,
            0x7f8d292f, 0xac7766f3, 0x19fadc21, 0x28d12941, 0x575c006e, 0xd014f9a8, 0xc9ee2589,
            0xe13f0cc8, 0xb6630ca6,
        ];
        const DEC_WANT: &[u32] = &[
            0xd014f9a8, 0xc9ee2589, 0xe13f0cc8, 0xb6630ca6, 0xc7b5a63, 0x1319eafe, 0xb0398890,
            0x664cfbb4, 0xdf7d925a, 0x1f62b09d, 0xa320626e, 0xd6757324, 0x12c07647, 0xc01f22c7,
            0xbc42d2f3, 0x7555114a, 0x6efcd876, 0xd2df5480, 0x7c5df034, 0xc917c3b9, 0x6ea30afc,
            0xbc238cf6, 0xae82a4b4, 0xb54a338d, 0x90884413, 0xd280860a, 0x12a12842, 0x1bc89739,
            0x7c1f13f7, 0x4208c219, 0xc021ae48, 0x969bf7b, 0xcc7505eb, 0x3e17d1ee, 0x82296c51,
            0xc9481133, 0x2b3708a7, 0xf262d405, 0xbc3ebdbf, 0x4b617d62, 0x2b7e1516, 0x28aed2a6,
            0xabf71588, 0x9cf4f3c,
        ];

        // SAFETY: We checked `supported()`.
        let enc = unsafe { AesEnc128::new(&KEY) };
        let got = enc.round_keys();
        assert_eq!(got, ENC_WANT);

        // SAFETY: We checked `supported()`.
        let dec = unsafe { AesDec128::from_enc(&enc) };
        let got = dec.round_keys();
        assert_eq!(got, DEC_WANT);
    }

    #[test]
    fn test_crypt_fips197() {
        if !supported() {
            return;
        }

        const PT: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];

        // AES-128
        {
            const KEY: [u8; 16] = [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f,
            ];
            const CT: [u8; 16] = [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a,
            ];

            // SAFETY: We checked `supported()`.
            let enc = unsafe { AesEnc128::new(&KEY) };
            // SAFETY: We checked `supported()`.
            let dec = unsafe { AesDec128::from_enc(&enc) };
            let mut got = Block::<U16>::default();
            // SAFETY: We checked `supported()`.
            unsafe { enc.encrypt_block(&mut got, &PT.into()) };
            assert_eq!(got.as_slice(), &CT, "AES-128 `encrypt_block`");
            // SAFETY: We checked `supported()`.
            unsafe { dec.decrypt_block(&mut got, &CT.into()) };
            assert_eq!(got.as_slice(), &PT, "AES-128 `decrypt_block`");

            let mut got = PT.into();
            // SAFETY: We checked `supported()`.
            unsafe { enc.encrypt_block_in_place(&mut got) };
            assert_eq!(got.as_slice(), &CT, "AES-128 `encrypt_block_in_place`");
            // SAFETY: We checked `supported()`.
            unsafe { dec.decrypt_block_in_place(&mut got) };
            assert_eq!(got.as_slice(), &PT, "AES-128 `decrypt_block_in_place`");
        }

        // AES-192
        {
            const KEY: [u8; 24] = [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            ];
            const CT: [u8; 16] = [
                0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d,
                0x71, 0x91,
            ];

            // SAFETY: We checked `supported()`.
            let enc = unsafe { AesEnc192::new(&KEY) };
            // SAFETY: We checked `supported()`.
            let dec = unsafe { AesDec192::from_enc(&enc) };
            let mut got = Block::<U16>::default();
            // SAFETY: We checked `supported()`.
            unsafe { enc.encrypt_block(&mut got, &PT.into()) };
            assert_eq!(got.as_slice(), &CT, "AES-192 `encrypt_block`");
            // SAFETY: We checked `supported()`.
            unsafe { dec.decrypt_block(&mut got, &CT.into()) };
            assert_eq!(got.as_slice(), &PT, "AES-192 `decrypt_block`");
        }

        // AES-256
        {
            const KEY: [u8; 32] = [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
                0x1c, 0x1d, 0x1e, 0x1f,
            ];
            const CT: [u8; 16] = [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
                0x60, 0x89,
            ];

            // SAFETY: We checked `supported()`.
            let enc = unsafe { AesEnc256::new(&KEY) };
            // SAFETY: We checked `supported()`.
            let dec = unsafe { AesDec256::from_enc(&enc) };
            let mut got = Block::<U16>::default();
            // SAFETY: We checked `supported()`.
            unsafe { enc.encrypt_block(&mut got, &PT.into()) };
            assert_eq!(got.as_slice(), &CT, "AES-256 `encrypt_block`");
            // SAFETY: We checked `supported()`.
            unsafe { dec.decrypt_block(&mut got, &CT.into()) };
            assert_eq!(got.as_slice(), &PT, "AES-256 `decrypt_block`");
        }
    }
}
