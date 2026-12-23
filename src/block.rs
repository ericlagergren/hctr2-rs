use generic_array::{ArrayLength, GenericArray};
use typenum::{NonZero, UInt};

/// A block cipher.
///
/// # ⚠️ Warning
///
/// This is a low-level primitive. Only use it if you know what
/// you are doing.
pub trait BlockCipher: BlockSize + Sized {
    /// Encrypt block(s) with a particular backend.
    fn encrypt_with_backend(&self, f: impl BlockClosure<BlockSize = Self::BlockSize>);

    /// Encrypts `src` into `dst`.
    fn encrypt_block(&self, dst: &mut Block<Self>, src: &Block<Self>) {
        self.encrypt_with_backend(BlockCtx { dst, src });
    }

    /// Encrypts `block` in place.
    fn encrypt_block_in_place(&self, block: &mut Block<Self>) {
        self.encrypt_with_backend(InPlaceBlockCtx { block });
    }

    /// Decrypt block(s) with a particular backend.
    fn decrypt_with_backend(&self, f: impl BlockClosure<BlockSize = Self::BlockSize>);

    /// Decrypts `src` into `dst`.
    fn decrypt_block(&self, dst: &mut Block<Self>, src: &Block<Self>) {
        self.decrypt_with_backend(BlockCtx { dst, src });
    }
}

impl<C: BlockCipher> BlockCipher for &C {
    fn encrypt_with_backend(&self, f: impl BlockClosure<BlockSize = Self::BlockSize>) {
        (*self).encrypt_with_backend(f)
    }
    fn encrypt_block(&self, dst: &mut Block<Self>, src: &Block<Self>) {
        (*self).encrypt_block(dst, src)
    }
    fn encrypt_block_in_place(&self, block: &mut Block<Self>) {
        (*self).encrypt_block_in_place(block)
    }
    fn decrypt_with_backend(&self, f: impl BlockClosure<BlockSize = Self::BlockSize>) {
        (*self).decrypt_with_backend(f)
    }
    fn decrypt_block(&self, dst: &mut Block<Self>, src: &Block<Self>) {
        (*self).decrypt_block(dst, src)
    }
}

/// Used by [`BlockBackend`].
///
/// # ⚠️ Warning
///
/// This is a low-level primitive. Only use it if you know what
/// you are doing.
pub trait BlockClosure: BlockSize {
    /// Invokes the closure with a [`BlockBackend`].
    fn call<B: BlockBackend<BlockSize = Self::BlockSize>>(self, backend: &mut B);
}

/// Specifies the size of blocks used.
pub trait BlockSize {
    /// The size in bytes of a block (must be non-zero).
    type BlockSize: ArrayLength + NonZero;
}

impl<T: BlockSize> BlockSize for &T {
    type BlockSize = T::BlockSize;
}

impl<T: BlockSize> BlockSize for &mut T {
    type BlockSize = T::BlockSize;
}

impl<U, B> BlockSize for UInt<U, B>
where
    Self: ArrayLength + NonZero,
{
    type BlockSize = Self;
}

/// A single block of data.
///
/// # ⚠️ Warning
///
/// This is a low-level primitive. Only use it if you know what
/// you are doing.
pub type Block<C> = GenericArray<u8, <C as BlockSize>::BlockSize>;

/// Implemented by block cipher backends.
///
/// # ⚠️ Warning
///
/// This is a low-level primitive. Only use it if you know what
/// you are doing.
pub trait BlockBackend: BlockSize + Stride {
    /// Process a single block from `src` into `dst`.
    fn proc_block(&self, dst: &mut Block<Self>, src: &Block<Self>);

    /// Process a single block in place.
    fn proc_block_in_place(&self, block: &mut Block<Self>);

    /// Process a multiple blocks from `src` into `dst`.
    #[inline(always)]
    fn proc_blocks(&self, dst: &mut Blocks<Self>, src: &Blocks<Self>) {
        assert_eq!(dst.len(), src.len());

        for (dst, src) in dst.iter_mut().zip(src.iter()) {
            self.proc_block(dst, src);
        }
    }

    /// Process a multiple blocks in place.
    #[inline(always)]
    fn proc_blocks_in_place(&self, blocks: &mut Blocks<Self>) {
        for block in blocks {
            self.proc_block_in_place(block);
        }
    }
}

/// Specifies the number of blocks processed at once.
///
/// # ⚠️ Warning
///
/// This is a low-level primitive. Only use it if you know what
/// you are doing.
pub trait Stride {
    /// The number of blocks processed at once (must be non-zero).
    type Stride: ArrayLength + NonZero;
}

impl<T: ArrayLength + NonZero> Stride for T {
    type Stride = T;
}

/// A group of blocks processed at once.
///
/// # ⚠️ Warning
///
/// This is a low-level primitive. Only use it if you know what
/// you are doing.
pub type Blocks<B> = GenericArray<Block<B>, <B as Stride>::Stride>;

struct BlockCtx<'a, S: ArrayLength + NonZero> {
    dst: &'a mut Block<Self>,
    src: &'a Block<Self>,
}

impl<S: ArrayLength + NonZero> BlockSize for BlockCtx<'_, S> {
    type BlockSize = S;
}

impl<S: ArrayLength + NonZero> BlockClosure for BlockCtx<'_, S> {
    #[inline(always)]
    fn call<B: BlockBackend<BlockSize = S>>(self, backend: &mut B) {
        backend.proc_block(self.dst, self.src)
    }
}

struct InPlaceBlockCtx<'a, S: ArrayLength + NonZero> {
    block: &'a mut Block<Self>,
}

impl<S: ArrayLength + NonZero> BlockSize for InPlaceBlockCtx<'_, S> {
    type BlockSize = S;
}

impl<S: ArrayLength + NonZero> BlockClosure for InPlaceBlockCtx<'_, S> {
    #[inline(always)]
    fn call<B: BlockBackend<BlockSize = S>>(self, backend: &mut B) {
        backend.proc_block_in_place(self.block)
    }
}

/// A [`BlockBackend`] by ref.
#[cfg(feature = "aes")]
#[repr(transparent)]
pub(crate) struct ByRef<'a, B>(pub &'a B);

#[cfg(feature = "aes")]
impl<B: Stride> Stride for ByRef<'_, B> {
    type Stride = B::Stride;
}

#[cfg(feature = "aes")]
impl<B: BlockSize> BlockSize for ByRef<'_, B> {
    type BlockSize = B::BlockSize;
}

#[cfg(feature = "aes")]
impl<B: BlockBackend> BlockBackend for ByRef<'_, B> {
    #[inline(always)]
    fn proc_block(&self, dst: &mut Block<Self>, src: &Block<Self>) {
        self.0.proc_block(dst, src)
    }

    #[inline(always)]
    fn proc_block_in_place(&self, block: &mut Block<Self>) {
        self.0.proc_block_in_place(block)
    }

    #[inline(always)]
    fn proc_blocks(&self, dst: &mut Blocks<Self>, src: &Blocks<Self>) {
        self.0.proc_blocks(dst, src)
    }

    #[inline(always)]
    fn proc_blocks_in_place(&self, blocks: &mut Blocks<Self>) {
        self.0.proc_blocks_in_place(blocks)
    }
}
