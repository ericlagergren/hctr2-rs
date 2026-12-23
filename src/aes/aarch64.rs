//! AArch64 implementation.

#![cfg(all(
    not(feature = "soft"),
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon",
))]

use core::{
    arch::aarch64::{
        uint8x16_t, uint8x16x4_t, vaesdq_u8, vaeseq_u8, vaesimcq_u8, vaesmcq_u8, vdupq_n_u32,
        vdupq_n_u64, vdupq_n_u8, veorq_u8, vgetq_lane_u32, vld1q_u8, vld1q_u8_x4,
        vreinterpretq_u32_u8, vreinterpretq_u8_u32, vreinterpretq_u8_u64, vsetq_lane_u64, vst1q_u8,
        vst1q_u8_x4,
    },
    array, slice,
};

use typenum::{U16, U8};

use crate::{
    block::{Block, BlockBackend, BlockSize, Blocks, ByRef, Stride},
    util::{xor_block_into, xor_in_place},
};

const fn check_sizes<const K: usize, const N: usize>() {
    const { assert!((K == 16 && N == 11) || (K == 24 && N == 13) || (K == 32 && N == 15)) }
}

// NB: `aes` implies `neon`.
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
    /// The NEON and AES architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "neon,aes")]
    pub unsafe fn new(key: &[u8; K]) -> Self {
        const { check_sizes::<K, N>() }

        // SAFETY: Caller guarantees NEON and AES are enabled.
        let enc = unsafe { AesEnc::<K, N>::new(key) };
        // SAFETY: Caller guarantees NEON and AES are enabled.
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
    keys: [uint8x16_t; N],
}

impl<const K: usize, const N: usize> AesEnc<K, N> {
    /// # Safety
    ///
    /// The NEON and AES architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "neon,aes")]
    unsafe fn new(key: &[u8; K]) -> Self {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        // SAFETY: `expand_key` requires the `aes` and
        // `neon` target features, which we have.
        let keys = unsafe { expand_key(key) };
        Self { keys }
    }

    /// # Safety
    ///
    /// The NEON and AES architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "neon,aes")]
    unsafe fn encrypt_block(&self, dst: &mut Block<Self>, src: &Block<Self>) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        // SAFETY: `src` is a 16-byte block valid for reads.
        let mut block = [unsafe { vld1q_u8(src.as_ptr()) }];
        // SAFETY: Caller guarantees NEON and AES are enabled.
        unsafe { encrypt_blocks(&self.keys, &mut block) };
        // SAFETY: `dst` is a 16-byte block valid for writes.
        unsafe { vst1q_u8(dst.as_mut_ptr(), block[0]) };
    }

    /// # Safety
    ///
    /// The NEON and AES architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "neon,aes")]
    #[allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "N is 11, 13, or 15 per check_sizes."
    )]
    unsafe fn encrypt_blocks(&self, dst: &mut [Block<Self>], src: &[Block<Self>]) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        const STRIDE: usize = 8;
        let (dst_chunks, dst_rem) = dst.as_chunks_mut::<STRIDE>();
        let (src_chunks, src_rem) = src.as_chunks::<STRIDE>();
        let mut blocks: [uint8x16_t; STRIDE] = array::from_fn(|_| vdupq_n_u8(0));
        for (dst, src) in dst_chunks.iter_mut().zip(src_chunks) {
            for (block, src) in blocks.iter_mut().zip(src) {
                // SAFETY: `src` is a 16-byte block valid for reads.
                *block = unsafe { vld1q_u8(src.as_ptr()) };
            }

            // SAFETY: Caller guarantees NEON and AES are enabled.
            unsafe { encrypt_blocks(&self.keys, &mut blocks) };

            for (dst, src) in dst.iter_mut().zip(blocks) {
                // SAFETY: `dst` is a 16-byte block valid for writes.
                unsafe { vst1q_u8(dst.as_mut_ptr(), src) };
            }
        }

        for (dst, src) in dst_rem.iter_mut().zip(src_rem) {
            // SAFETY: `src` is a 16-byte block valid for reads.
            let mut block = [unsafe { vld1q_u8(src.as_ptr()) }];
            // SAFETY: Caller guarantees NEON and AES are enabled.
            unsafe { encrypt_blocks(&self.keys, &mut block) };
            // SAFETY: `dst` is a 16-byte block valid for writes.
            unsafe { vst1q_u8(dst.as_mut_ptr(), block[0]) };
        }
    }

    /// # Safety
    ///
    /// The NEON and AES architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "neon,aes")]
    #[allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "STRIDE is 8 and N is 11, 13, or 15."
    )]
    unsafe fn encrypt_blocks_in_place(&self, blocks: &mut [Block<Self>]) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        const STRIDE: usize = 8;
        let (chunks, rem) = blocks.as_chunks_mut::<STRIDE>();
        for chunk in chunks {
            let (lo, hi) = chunk.split_at(STRIDE / 2);
            // SAFETY: `lo` and `hi` each contain 4 16-byte blocks.
            let uint8x16x4_t(p0, p1, p2, p3) = unsafe { vld1q_u8_x4(lo.as_ptr().cast()) };
            // SAFETY: `hi` contains 4 16-byte blocks.
            let uint8x16x4_t(p4, p5, p6, p7) = unsafe { vld1q_u8_x4(hi.as_ptr().cast()) };

            let mut blocks = [p0, p1, p2, p3, p4, p5, p6, p7];
            // SAFETY: Caller guarantees NEON and AES are enabled.
            unsafe { encrypt_blocks(&self.keys, &mut blocks) };

            let (lo, hi) = chunk.split_at_mut(STRIDE / 2);
            // SAFETY: `lo` contains 4 16-byte blocks valid for writes.
            unsafe {
                vst1q_u8_x4(
                    lo.as_mut_ptr().cast(),
                    uint8x16x4_t(blocks[0], blocks[1], blocks[2], blocks[3]),
                );
            }
            // SAFETY: `hi` contains 4 16-byte blocks valid for writes.
            unsafe {
                vst1q_u8_x4(
                    hi.as_mut_ptr().cast(),
                    uint8x16x4_t(blocks[4], blocks[5], blocks[6], blocks[7]),
                );
            }
        }

        for chunk in rem {
            // SAFETY: `chunk` is a 16-byte block valid for reads.
            let mut block = [unsafe { vld1q_u8(chunk.as_ptr()) }];
            // SAFETY: Caller guarantees NEON and AES are enabled.
            unsafe { encrypt_blocks(&self.keys, &mut block) };
            // SAFETY: `chunk` is a 16-byte block valid for writes.
            unsafe { vst1q_u8(chunk.as_mut_ptr(), block[0]) };
        }
    }

    /// # Safety
    ///
    /// The NEON and AES architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "neon,aes")]
    unsafe fn encrypt_block_in_place(&self, data: &mut Block<Self>) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        // SAFETY: `data` is a 16-byte block valid for reads.
        let mut block = [unsafe { vld1q_u8(data.as_ptr()) }];
        // SAFETY: Caller guarantees NEON and AES are enabled.
        unsafe { encrypt_blocks(&self.keys, &mut block) };
        // SAFETY: `data` is a 16-byte block valid for writes.
        unsafe { vst1q_u8(data.as_mut_ptr(), block[0]) };
    }

    /// # Safety
    ///
    /// The NEON and AES architectural features must be enabled.
    #[inline]
    #[target_feature(enable = "neon,aes")]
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
        // SAFETY: `nonce` is a 16-byte block valid for reads.
        let nonce = unsafe { vld1q_u8(nonce.as_ptr()) };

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
        let mut vctr: [uint8x16_t; STRIDE] = array::from_fn(|_| vdupq_n_u8(0));
        for (dst, src) in dst_chunks.iter_mut().zip(src_chunks) {
            let (lo, hi) = src.split_at(src.len() / 2);
            // SAFETY: `lo` and `hi` each contain 4 16-byte blocks.
            let uint8x16x4_t(p0, p1, p2, p3) = unsafe { vld1q_u8_x4(lo.as_ptr().cast()) };
            // SAFETY: `hi` contains 4 16-byte blocks.
            let uint8x16x4_t(p4, p5, p6, p7) = unsafe { vld1q_u8_x4(hi.as_ptr().cast()) };
            let stride = [p0, p1, p2, p3, p4, p5, p6, p7];

            for (i, ctr) in vctr.iter_mut().enumerate() {
                let tmp = vsetq_lane_u64(idx + i as u64, vdupq_n_u64(0), 0);
                *ctr = veorq_u8(vreinterpretq_u8_u64(tmp), nonce);
            }

            let (head, tail) = self.keys.split_at(self.keys.len() - 2);
            for &rk in head {
                for block in vctr.iter_mut() {
                    *block = vaeseq_u8(*block, rk);
                    *block = vaesmcq_u8(*block);
                }
            }
            for (block, src) in vctr.iter_mut().zip(stride) {
                *block = vaeseq_u8(*block, tail[0]);
                *block = veorq_u8(*block, tail[1]);
                *block = veorq_u8(*block, src);
            }

            let n = dst.len() / 2;
            let (lo, hi) = dst.split_at_mut(n);
            // SAFETY: `lo` contains 4 16-byte blocks valid for writes.
            unsafe {
                vst1q_u8_x4(
                    lo.as_mut_ptr().cast(),
                    uint8x16x4_t(vctr[0], vctr[1], vctr[2], vctr[3]),
                );
            }
            // SAFETY: `hi` contains 4 16-byte blocks valid for writes.
            unsafe {
                vst1q_u8_x4(
                    hi.as_mut_ptr().cast(),
                    uint8x16x4_t(vctr[4], vctr[5], vctr[6], vctr[7]),
                );
            }

            idx += STRIDE as u64;
        }

        // Handle single blocks.
        for (dst, src) in dst_blocks.iter_mut().zip(src_blocks) {
            let mut ctr = [{
                let tmp = vsetq_lane_u64(idx, vdupq_n_u64(0), 0);
                veorq_u8(vreinterpretq_u8_u64(tmp), nonce)
            }];

            // SAFETY: Caller guarantees NEON and AES are enabled.
            unsafe { encrypt_blocks(&self.keys, &mut ctr) };

            // SAFETY: `src` is a 16-byte block valid for reads.
            let src = unsafe { vld1q_u8(src.as_ptr()) };
            // SAFETY: `dst` is a 16-byte block valid for writes.
            unsafe { vst1q_u8(dst.as_mut_ptr(), veorq_u8(ctr[0], src)) };

            idx += 1;
        }

        if !dst_tail.is_empty() {
            let mut ctr = [{
                let tmp = vsetq_lane_u64(idx, vdupq_n_u64(0), 0);
                veorq_u8(vreinterpretq_u8_u64(tmp), nonce)
            }];

            // SAFETY: Caller guarantees NEON and AES are enabled.
            unsafe { encrypt_blocks(&self.keys, &mut ctr) };

            let mut tmp = Block::<Self>::default();
            // SAFETY: `tmp` is a 16-byte block valid for writes.
            unsafe { vst1q_u8(tmp.as_mut_ptr(), ctr[0]) };
            xor_block_into::<Self>(dst_tail, src_tail, &tmp);
            #[cfg(feature = "zeroize")]
            zeroize::Zeroize::zeroize(tmp.as_mut_slice());
        }
    }

    /// # Safety
    ///
    /// The NEON and AES architectural features must be enabled.
    #[inline]
    #[target_feature(enable = "neon,aes")]
    #[allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "STRIDE is 8, N is 11/13/15, and counter fits in u64."
    )]
    pub unsafe fn apply_xctr_keystream_in_place(&self, data: &mut [u8], nonce: &Block<Self>) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        let mut idx = 1u64;
        // SAFETY: `nonce` is a 16-byte block valid for reads.
        let nonce = unsafe { vld1q_u8(nonce.as_ptr()) };

        let (chunks, blocks, tail) = {
            let (head, tail) = Block::<Self>::chunks_from_slice_mut(data);
            let (chunks, blocks) = Blocks::<Self>::chunks_from_slice_mut(head);
            (chunks, blocks, tail)
        };

        // Handle 8 blocks at a time.
        const STRIDE: usize = 8;
        let mut vctr: [uint8x16_t; STRIDE] = array::from_fn(|_| vdupq_n_u8(0));
        let mut stride: [uint8x16_t; STRIDE] = array::from_fn(|_| vdupq_n_u8(0));
        for chunk in chunks {
            for (dst, src) in stride.iter_mut().zip(chunk.iter()) {
                // SAFETY: `src` is a 16-byte block valid for reads.
                *dst = unsafe { vld1q_u8(src.as_ptr()) };
            }

            for (i, ctr) in vctr.iter_mut().enumerate() {
                let tmp = vsetq_lane_u64(idx + i as u64, vdupq_n_u64(0), 0);
                *ctr = veorq_u8(vreinterpretq_u8_u64(tmp), nonce);
            }

            // SAFETY: Caller guarantees NEON and AES are enabled.
            unsafe { encrypt_blocks(&self.keys, &mut vctr) };

            for ((dst, ctr), src) in chunk.iter_mut().zip(vctr).zip(stride) {
                // SAFETY: `dst` is a 16-byte block valid for writes.
                unsafe { vst1q_u8(dst.as_mut_ptr(), veorq_u8(ctr, src)) };
            }

            idx += STRIDE as u64;
        }

        // Handle single blocks.
        for block in blocks {
            let mut ctr = [{
                let tmp = vsetq_lane_u64(idx, vdupq_n_u64(0), 0);
                veorq_u8(vreinterpretq_u8_u64(tmp), nonce)
            }];

            // SAFETY: Caller guarantees NEON and AES are enabled.
            unsafe { encrypt_blocks(&self.keys, &mut ctr) };

            // SAFETY: `block` is a 16-byte block valid for reads.
            let src = unsafe { vld1q_u8(block.as_ptr()) };
            // SAFETY: `block` is a 16-byte block valid for writes.
            unsafe { vst1q_u8(block.as_mut_ptr(), veorq_u8(ctr[0], src)) };

            idx += 1;
        }

        if !tail.is_empty() {
            let mut ctr = [{
                let tmp = vsetq_lane_u64(idx, vdupq_n_u64(0), 0);
                veorq_u8(vreinterpretq_u8_u64(tmp), nonce)
            }];

            // SAFETY: Caller guarantees NEON and AES are enabled.
            unsafe { encrypt_blocks(&self.keys, &mut ctr) };

            let mut tmp = Block::<Self>::default();
            // SAFETY: `tmp` is a 16-byte block valid for writes.
            unsafe { vst1q_u8(tmp.as_mut_ptr(), ctr[0]) };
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

        // SAFETY: We've asserted that we have AES support.
        unsafe { self.encrypt_block(dst, src) }
    }

    #[inline(always)]
    fn proc_block_in_place(&self, block: &mut Block<Self>) {
        const { check_sizes::<K, N>() }
        assert!(supported());

        // SAFETY: We've asserted that we have AES support.
        unsafe { self.encrypt_block_in_place(block) }
    }

    #[inline(always)]
    fn proc_blocks(&self, dst: &mut Blocks<Self>, src: &Blocks<Self>) {
        const { check_sizes::<K, N>() }
        assert!(supported());

        // SAFETY: We've asserted that we have AES support.
        unsafe { self.encrypt_blocks(dst, src) }
    }

    #[inline(always)]
    fn proc_blocks_in_place(&self, blocks: &mut Blocks<Self>) {
        const { check_sizes::<K, N>() }
        assert!(supported());

        // SAFETY: We've asserted that we have AES support.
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
#[target_feature(enable = "neon,aes")]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "N is 11, 13, or 15 per check_sizes."
)]
unsafe fn encrypt_blocks<const N: usize, const B: usize>(
    keys: &[uint8x16_t; N],
    blocks: &mut [uint8x16_t; B],
) {
    let (head, tail) = keys.split_at(keys.len() - 2);
    for &rk in head {
        for block in blocks.iter_mut() {
            *block = vaeseq_u8(*block, rk);
            *block = vaesmcq_u8(*block);
        }
    }
    for block in blocks.iter_mut() {
        *block = vaeseq_u8(*block, tail[0]);
        *block = veorq_u8(*block, tail[1]);
    }
}

#[inline]
#[target_feature(enable = "neon,aes")]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "N is 11, 13, or 15 per check_sizes."
)]
unsafe fn decrypt_blocks<const N: usize, const B: usize>(
    keys: &[uint8x16_t; N],
    blocks: &mut [uint8x16_t; B],
) {
    let (head, tail) = keys.split_at(keys.len() - 2);
    for &rk in head {
        for block in blocks.iter_mut() {
            *block = vaesdq_u8(*block, rk);
            *block = vaesimcq_u8(*block);
        }
    }
    for block in blocks.iter_mut() {
        *block = vaesdq_u8(*block, tail[0]);
        *block = veorq_u8(*block, tail[1]);
    }
}

/// - `K`: key size in bytes.
/// - `N`: number of round keys.
#[derive(Clone)]
#[repr(transparent)]
pub(super) struct AesDec<const K: usize, const N: usize> {
    keys: [uint8x16_t; N],
}

impl<const K: usize, const N: usize> AesDec<K, N> {
    /// # Safety
    ///
    /// The NEON and AES architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "neon,aes")]
    unsafe fn from_enc(enc: &AesEnc<K, N>) -> Self {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        // SAFETY: `invert_enc_keys` requires the `aes`
        // and `neon` target features, which we have.
        let keys = unsafe { invert_enc_keys(&enc.keys) };
        Self { keys }
    }

    /// # Safety
    ///
    /// The NEON and AES architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "neon,aes")]
    unsafe fn decrypt_block(&self, dst: &mut Block<Self>, src: &Block<Self>) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        // SAFETY: `src` is a 16-byte block valid for reads.
        let mut block = [unsafe { vld1q_u8(src.as_ptr()) }];
        // SAFETY: Caller guarantees NEON and AES are enabled.
        unsafe { decrypt_blocks(&self.keys, &mut block) };
        // SAFETY: `dst` is a 16-byte block valid for writes.
        unsafe { vst1q_u8(dst.as_mut_ptr(), block[0]) };
    }

    /// # Safety
    ///
    /// The NEON and AES architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "neon,aes")]
    unsafe fn decrypt_block_in_place(&self, data: &mut Block<Self>) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        // SAFETY: `data` is a 16-byte block valid for reads.
        let mut block = [unsafe { vld1q_u8(data.as_ptr()) }];
        // SAFETY: Caller guarantees NEON and AES are enabled.
        unsafe { decrypt_blocks(&self.keys, &mut block) };
        // SAFETY: `data` is a 16-byte block valid for writes.
        unsafe { vst1q_u8(data.as_mut_ptr(), block[0]) };
    }

    /// # Safety
    ///
    /// The NEON and AES architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "neon,aes")]
    unsafe fn decrypt_blocks(&self, dst: &mut [Block<Self>], src: &[Block<Self>]) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        const STRIDE: usize = 8;
        let (dst_chunks, dst_rem) = dst.as_chunks_mut::<STRIDE>();
        let (src_chunks, src_rem) = src.as_chunks::<STRIDE>();
        let mut blocks: [uint8x16_t; STRIDE] = array::from_fn(|_| vdupq_n_u8(0));
        for (dst, src) in dst_chunks.iter_mut().zip(src_chunks) {
            for (block, src) in blocks.iter_mut().zip(src) {
                // SAFETY: `src` is a 16-byte block valid for reads.
                *block = unsafe { vld1q_u8(src.as_ptr()) };
            }

            // SAFETY: Caller guarantees NEON and AES are enabled.
            unsafe { decrypt_blocks(&self.keys, &mut blocks) };

            for (dst, src) in dst.iter_mut().zip(blocks) {
                // SAFETY: `dst` is a 16-byte block valid for writes.
                unsafe { vst1q_u8(dst.as_mut_ptr(), src) };
            }
        }

        for (dst, src) in dst_rem.iter_mut().zip(src_rem) {
            // SAFETY: `src` is a 16-byte block valid for reads.
            let mut block = [unsafe { vld1q_u8(src.as_ptr()) }];
            // SAFETY: Caller guarantees NEON and AES are enabled.
            unsafe { decrypt_blocks(&self.keys, &mut block) };
            // SAFETY: `dst` is a 16-byte block valid for writes.
            unsafe { vst1q_u8(dst.as_mut_ptr(), block[0]) };
        }
    }

    /// # Safety
    ///
    /// The NEON and AES architectural features must be
    /// enabled.
    #[inline]
    #[target_feature(enable = "neon,aes")]
    #[allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "STRIDE is 8."
    )]
    unsafe fn decrypt_blocks_in_place(&self, blocks: &mut [Block<Self>]) {
        const { check_sizes::<K, N>() }
        debug_assert!(supported());

        const STRIDE: usize = 8;
        let (chunks, rem) = blocks.as_chunks_mut::<STRIDE>();
        for chunk in chunks {
            let (lo, hi) = chunk.split_at(STRIDE / 2);
            // SAFETY: `lo` and `hi` each contain 4 16-byte blocks.
            let uint8x16x4_t(p0, p1, p2, p3) = unsafe { vld1q_u8_x4(lo.as_ptr().cast()) };
            // SAFETY: `hi` contains 4 16-byte blocks.
            let uint8x16x4_t(p4, p5, p6, p7) = unsafe { vld1q_u8_x4(hi.as_ptr().cast()) };

            let mut blocks = [p0, p1, p2, p3, p4, p5, p6, p7];
            // SAFETY: Caller guarantees NEON and AES are enabled.
            unsafe { decrypt_blocks(&self.keys, &mut blocks) };

            let (lo, hi) = chunk.split_at_mut(STRIDE / 2);
            // SAFETY: `lo` contains 4 16-byte blocks valid for writes.
            unsafe {
                vst1q_u8_x4(
                    lo.as_mut_ptr().cast(),
                    uint8x16x4_t(blocks[0], blocks[1], blocks[2], blocks[3]),
                );
            }
            // SAFETY: `hi` contains 4 16-byte blocks valid for writes.
            unsafe {
                vst1q_u8_x4(
                    hi.as_mut_ptr().cast(),
                    uint8x16x4_t(blocks[4], blocks[5], blocks[6], blocks[7]),
                );
            }
        }

        for chunk in rem {
            // SAFETY: `chunk` is a 16-byte block valid for reads.
            let mut block = [unsafe { vld1q_u8(chunk.as_ptr()) }];
            // SAFETY: Caller guarantees NEON and AES are enabled.
            unsafe { decrypt_blocks(&self.keys, &mut block) };
            // SAFETY: `chunk` is a 16-byte block valid for writes.
            unsafe { vst1q_u8(chunk.as_mut_ptr(), block[0]) };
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

        // SAFETY: We've asserted that we have AES support.
        unsafe { self.decrypt_block(dst, src) }
    }

    #[inline(always)]
    fn proc_block_in_place(&self, block: &mut Block<Self>) {
        const { check_sizes::<K, N>() }
        assert!(supported());

        // SAFETY: We've asserted that we have AES support.
        unsafe { self.decrypt_block_in_place(block) }
    }

    #[inline(always)]
    fn proc_blocks(&self, dst: &mut Blocks<Self>, src: &Blocks<Self>) {
        const { check_sizes::<K, N>() }
        assert!(supported());

        // SAFETY: We've asserted that we have AES support.
        unsafe { self.decrypt_blocks(dst, src) }
    }

    #[inline(always)]
    fn proc_blocks_in_place(&self, blocks: &mut Blocks<Self>) {
        const { check_sizes::<K, N>() }
        assert!(supported());

        // SAFETY: We've asserted that we have AES support.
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
/// The NEON and AES architectural features must be enabled.
#[inline]
#[target_feature(enable = "neon,aes")]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "K and N are validated by check_sizes."
)]
unsafe fn expand_key<const K: usize, const N: usize>(key: &[u8; K]) -> [uint8x16_t; N] {
    const { check_sizes::<K, N>() }
    debug_assert!(supported());

    let mut keys = array::from_fn(|_| vdupq_n_u8(0));

    const {
        assert!(align_of::<uint8x16_t>() >= align_of::<u32>());
        assert!(size_of::<uint8x16_t>() == size_of::<u32>() * 4);
    }
    // SAFETY:
    // - The slice is a different view into `keys`, so it is
    //   valid for reads and writes.
    // - `uint8x16_t` is 4 times as large as `u32`, so the length
    //   of the slice is correct.
    // - `uint8x16_t` has greater alignment than `u32`.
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
            // SAFETY: Caller guarantees NEON and AES are enabled.
            temp = unsafe { sub_word(temp.rotate_right(8)) } ^ ROUND_CONSTS[i / nk - 1];
        } else if nk > 6 && i % nk == 4 {
            // SAFETY: Caller guarantees NEON and AES are enabled.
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
/// The NEON and AES architectural features must be enabled.
#[inline]
#[target_feature(enable = "neon,aes")]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "N is 11, 13, or 15 and i < N."
)]
unsafe fn invert_enc_keys<const N: usize>(keys: &[uint8x16_t; N]) -> [uint8x16_t; N] {
    const { assert!(N == 11 || N == 13 || N == 15) }
    debug_assert!(supported());

    array::from_fn(|i| {
        if i == 0 {
            keys[N - 1]
        } else if i < N - 1 {
            vaesimcq_u8(keys[N - 1 - i])
        } else {
            keys[0]
        }
    })
}

/// Applies the sbox to each byte in `w0`.
///
/// # Safety
///
/// The NEON and AES architectural features must be enabled.
#[inline]
#[target_feature(enable = "neon,aes")]
unsafe fn sub_word(w0: u32) -> u32 {
    // w -> [w, w, w, w]
    let w = vreinterpretq_u8_u32(vdupq_n_u32(w0));
    // enc = SubBytes(ShiftRows(w ^ 0))
    let enc = vaeseq_u8(w, vdupq_n_u8(0));
    // result = enc[0]
    vgetq_lane_u32(vreinterpretq_u32_u8(enc), 0)
}

#[cfg(test)]
#[allow(clippy::undocumented_unsafe_blocks)]
mod tests {
    use core::arch::aarch64::{vreinterpretq_u32_u8, vst1q_u32};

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
                    let k = unsafe { vreinterpretq_u32_u8(*k) };
                    let mut w = [0; 4];
                    unsafe {
                        vst1q_u32(w.as_mut_ptr(), k);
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
                    let k = unsafe { vreinterpretq_u32_u8(*k) };
                    let mut w = [0; 4];
                    unsafe {
                        vst1q_u32(w.as_mut_ptr(), k);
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

        let enc = unsafe { AesEnc128::new(&KEY) };
        let got = enc.round_keys();
        assert_eq!(got, ENC_WANT);

        let dec = unsafe { AesDec128::from_enc(&enc) };
        let got = dec.round_keys();
        assert_eq!(got, DEC_WANT);
    }

    #[test]
    fn test_crypt_aes128() {
        if !supported() {
            return;
        }

        const KEY: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        const PT: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        const CT: [u8; 16] = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];

        let enc = unsafe { AesEnc128::new(&KEY) };
        let mut got = Block::<U16>::default();
        unsafe { enc.encrypt_block(&mut got, &PT.into()) }
        assert_eq!(got.as_slice(), &CT, "`encrypt_block`");

        let dec = unsafe { AesDec128::from_enc(&enc) };
        unsafe { dec.decrypt_block(&mut got, &CT.into()) }
        assert_eq!(got.as_slice(), &PT, "`decrypt_block`");

        let mut got = PT.into();
        unsafe { enc.encrypt_block_in_place(&mut got) }
        assert_eq!(got.as_slice(), &CT, "`encrypt_block_in_place`");

        unsafe { dec.decrypt_block_in_place(&mut got) }
        assert_eq!(got.as_slice(), &PT, "`decrypt_block_in_place`");

        // AES-192
        {
            const KEY192: [u8; 24] = [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            ];
            const CT192: [u8; 16] = [
                0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d,
                0x71, 0x91,
            ];

            let enc = unsafe { AesEnc192::new(&KEY192) };
            let dec = unsafe { AesDec192::from_enc(&enc) };
            let mut got = Block::<U16>::default();
            unsafe { enc.encrypt_block(&mut got, &PT.into()) };
            assert_eq!(got.as_slice(), &CT192, "AES-192 `encrypt_block`");
            unsafe { dec.decrypt_block(&mut got, &CT192.into()) };
            assert_eq!(got.as_slice(), &PT, "AES-192 `decrypt_block`");
        }

        // AES-256
        {
            const KEY256: [u8; 32] = [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
                0x1c, 0x1d, 0x1e, 0x1f,
            ];
            const CT256: [u8; 16] = [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
                0x60, 0x89,
            ];

            let enc = unsafe { AesEnc256::new(&KEY256) };
            let dec = unsafe { AesDec256::from_enc(&enc) };
            let mut got = Block::<U16>::default();
            unsafe { enc.encrypt_block(&mut got, &PT.into()) };
            assert_eq!(got.as_slice(), &CT256, "AES-256 `encrypt_block`");
            unsafe { dec.decrypt_block(&mut got, &CT256.into()) };
            assert_eq!(got.as_slice(), &PT, "AES-256 `decrypt_block`");
        }
    }
}
