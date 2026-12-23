//! Stream ciphers.

use generic_array::ArrayLength;
use typenum::NonZero;

use super::util::{xor_blocks_in_place, xor_blocks_into, xor_in_place, xor_into};
use crate::block::{Block, BlockSize, Blocks, Stride};

/// Block-level stream cipher.
///
/// # ⚠️ Warning
///
/// This is a low-level primitive. Only use it if you know what
/// you are doing.
pub trait StreamCipherCore: BlockSize + Sized {
    /// Invokes the closure to process block(s).
    fn process_with_backend(&mut self, f: impl StreamClosure<BlockSize = Self::BlockSize>);

    /// Writes the next keystream block to `block`.
    #[inline]
    fn write_keystream_block(&mut self, block: &mut Block<Self>) {
        self.process_with_backend(WriteBlock { block });
    }

    /// Writes the next keystream blocks to `blocks`.
    #[inline]
    fn write_keystream_blocks(&mut self, blocks: &mut [Block<Self>]) {
        self.process_with_backend(WriteBlocks { blocks });
    }

    /// XORs `src` with the next keystream block and writes it to
    /// `dst`.
    #[inline]
    fn apply_keystream_block(&mut self, dst: &mut Block<Self>, src: &Block<Self>) {
        self.process_with_backend(ApplyBlock { dst, src });
    }

    /// XORs `block` with the next keystream block.
    #[inline]
    fn apply_keystream_block_in_place(&mut self, block: &mut Block<Self>) {
        self.process_with_backend(ApplyBlockInPlace { block });
    }

    /// XORs `src` with the next keystream blocks and writes them
    /// to `dst`.
    ///
    /// # Panics
    ///
    /// This method panics if `dst` and `src` have different
    /// lengths.
    #[inline]
    fn apply_keystream_blocks(&mut self, dst: &mut [Block<Self>], src: &[Block<Self>]) {
        assert_eq!(dst.len(), src.len());

        self.process_with_backend(ApplyBlocks { dst, src });
    }

    /// XORs `blocks` with the next keystream blocks.
    #[inline]
    fn apply_keystream_blocks_in_place(&mut self, blocks: &mut [Block<Self>]) {
        self.process_with_backend(ApplyBlocksInPlace { blocks });
    }
}

/// A [`StreamClosure`] that writes a single keystream block.
struct WriteBlock<'a, S: ArrayLength + NonZero> {
    block: &'a mut Block<Self>,
}

impl<S: ArrayLength + NonZero> BlockSize for WriteBlock<'_, S> {
    type BlockSize = S;
}

impl<S: ArrayLength + NonZero> StreamClosure for WriteBlock<'_, S> {
    #[inline(always)]
    fn call<B: StreamBackend<BlockSize = S>>(self, backend: &mut B) {
        backend.gen_ks_block(self.block);
    }
}

/// A [`StreamClosure`] that writes multiple keystream blocks.
struct WriteBlocks<'a, S: ArrayLength + NonZero> {
    blocks: &'a mut [Block<Self>],
}

impl<S: ArrayLength + NonZero> BlockSize for WriteBlocks<'_, S> {
    type BlockSize = S;
}

impl<S: ArrayLength + NonZero> StreamClosure for WriteBlocks<'_, S> {
    #[inline(always)]
    fn call<B: StreamBackend<BlockSize = S>>(self, backend: &mut B) {
        let (head, tail) = Blocks::<B>::chunks_from_slice_mut(self.blocks);
        for blocks in head {
            backend.gen_ks_blocks(blocks);
        }
        for block in tail {
            backend.gen_ks_block(block);
        }
    }
}

/// A [`StreamClosure`] that XORs a keystream block with
/// a plaintext block and outputs the resulting ciphertext block.
struct ApplyBlock<'dst, 'src, S: ArrayLength + NonZero> {
    dst: &'dst mut Block<Self>,
    src: &'src Block<Self>,
}

impl<S: ArrayLength + NonZero> BlockSize for ApplyBlock<'_, '_, S> {
    type BlockSize = S;
}

impl<S: ArrayLength + NonZero> StreamClosure for ApplyBlock<'_, '_, S> {
    #[inline(always)]
    fn call<B: StreamBackend<BlockSize = S>>(self, backend: &mut B) {
        let mut ks = Block::<B>::default();
        backend.gen_ks_block(&mut ks);
        xor_into(self.dst, &ks, self.src);
        #[cfg(feature = "zeroize")]
        zeroize::Zeroize::zeroize(ks.as_mut_slice());
    }
}

/// A [`StreamClosure`] that XORs a keystream block with
/// a plaintext block in place.
struct ApplyBlockInPlace<'a, S: ArrayLength + NonZero> {
    block: &'a mut Block<Self>,
}

impl<S: ArrayLength + NonZero> BlockSize for ApplyBlockInPlace<'_, S> {
    type BlockSize = S;
}

impl<S: ArrayLength + NonZero> StreamClosure for ApplyBlockInPlace<'_, S> {
    #[inline(always)]
    fn call<B: StreamBackend<BlockSize = S>>(self, backend: &mut B) {
        let mut ks = Block::<Self>::default();
        backend.gen_ks_block(&mut ks);
        xor_in_place(self.block, &ks);
        #[cfg(feature = "zeroize")]
        zeroize::Zeroize::zeroize(ks.as_mut_slice());
    }
}

/// A [`StreamClosure`] that XORs keystream blocks with plaintext
/// blocks and outputs the resulting ciphertext blocks.
struct ApplyBlocks<'dst, 'src, S: ArrayLength + NonZero> {
    dst: &'dst mut [Block<Self>],
    src: &'src [Block<Self>],
}

impl<S: ArrayLength + NonZero> BlockSize for ApplyBlocks<'_, '_, S> {
    type BlockSize = S;
}

impl<S: ArrayLength + NonZero> StreamClosure for ApplyBlocks<'_, '_, S> {
    #[inline(always)]
    fn call<B: StreamBackend<BlockSize = Self::BlockSize>>(self, backend: &mut B) {
        let (dst_head, dst_tail) = Blocks::<B>::chunks_from_slice_mut(self.dst);
        let (src_head, src_tail) = Blocks::<B>::chunks_from_slice(self.src);

        let mut ks = Blocks::<B>::default();
        for (dst, src) in dst_head.iter_mut().zip(src_head) {
            backend.gen_ks_blocks(&mut ks);
            xor_blocks_into::<B>(dst, &ks, src);
        }
        #[cfg(feature = "zeroize")]
        for b in &mut ks {
            zeroize::Zeroize::zeroize(b.as_mut_slice());
        }

        let mut ks = Block::<B>::default();
        for (dst, src) in dst_tail.iter_mut().zip(src_tail) {
            backend.gen_ks_block(&mut ks);
            xor_into(dst, &ks, src);
        }
        #[cfg(feature = "zeroize")]
        zeroize::Zeroize::zeroize(ks.as_mut_slice());
    }
}

/// A [`StreamClosure`] that XORs keystream blocks with plaintext
/// blocks in place.
struct ApplyBlocksInPlace<'a, S: ArrayLength + NonZero> {
    blocks: &'a mut [Block<Self>],
}

impl<S: ArrayLength + NonZero> BlockSize for ApplyBlocksInPlace<'_, S> {
    type BlockSize = S;
}

impl<S: ArrayLength + NonZero> StreamClosure for ApplyBlocksInPlace<'_, S> {
    #[inline(always)]
    fn call<B: StreamBackend<BlockSize = S>>(self, backend: &mut B) {
        let (head, tail) = Blocks::<B>::chunks_from_slice_mut(self.blocks);

        let mut ks = Blocks::<B>::default();
        for blocks in head {
            backend.gen_ks_blocks(&mut ks);
            xor_blocks_in_place::<B>(blocks, &ks);
        }
        #[cfg(feature = "zeroize")]
        for b in &mut ks {
            zeroize::Zeroize::zeroize(b.as_mut_slice());
        }

        let mut ks = Block::<B>::default();
        for block in tail {
            backend.gen_ks_block(&mut ks);
            xor_in_place(block, &ks);
        }
        #[cfg(feature = "zeroize")]
        zeroize::Zeroize::zeroize(ks.as_mut_slice());
    }
}

/// Used by [`StreamBackend`].
///
/// # ⚠️ Warning
///
/// This is a low-level primitive. Only use it if you know what
/// you are doing.
pub trait StreamClosure: BlockSize {
    /// Invokes the closure with a [`StreamBackend`].
    fn call<B: StreamBackend<BlockSize = Self::BlockSize>>(self, backend: &mut B);
}

/// Implemented by stream cipher backends.
///
/// # ⚠️ Warning
///
/// This is a low-level primitive. Only use it if you know what
/// you are doing.
pub trait StreamBackend: BlockSize + Stride {
    /// Writes the next keystream block to `block`.
    fn gen_ks_block(&mut self, block: &mut Block<Self>);

    /// Writes the next keystream blocks to `blocks`.
    #[inline(always)]
    fn gen_ks_blocks(&mut self, blocks: &mut Blocks<Self>) {
        for block in blocks {
            self.gen_ks_block(block);
        }
    }
}
