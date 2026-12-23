use super::block::{Block, BlockSize};

/// A polynomial hash function in `GF(2ⁿ)` where `n` is the block
/// size in bits.
///
/// # ⚠️ Warning
///
/// This is a low-level primitive. Only use it if you know what
/// you are doing.
pub trait Poly: BlockSize + Clone + Sized {
    /// Creates a new hash function.
    ///
    /// *Note*: `key` is the output of the block cipher.
    /// Implementations (including `Polyval`) do not necessarily
    /// reject an all-zero key.
    fn new(key: &Block<Self>) -> Self;

    /// Writes zero or more blocks to the hash.
    fn update(&mut self, blocks: &[Block<Self>]);

    /// Writes zero or more blocks to the running hash.
    ///
    /// `blocks` is padded with zeros out to a multiple of the
    /// block size.
    fn update_padded(&mut self, blocks: &[u8]) {
        let (head, tail) = Block::<Self>::chunks_from_slice(blocks);
        if !head.is_empty() {
            self.update(head);
        }
        if !tail.is_empty() {
            let mut block = Block::<Self>::default();
            #[allow(
                clippy::indexing_slicing,
                reason = "The compiler can prove the slice is in bounds."
            )]
            block[..tail.len()].copy_from_slice(tail);
            self.update(core::slice::from_ref(&block));
            #[cfg(feature = "zeroize")]
            zeroize::Zeroize::zeroize(block.as_mut_slice());
        }
    }

    /// The internal state of the hash function.
    ///
    /// This is typically a single field element in `GF(2ⁿ)`.
    ///
    /// *Note*: The state should NOT include the key.
    type State: Clone + Default + Sized;

    /// Exports the current state of the hash.
    fn export(&self) -> Self::State;

    /// Resets the hash function to `state`.
    ///
    /// *Note*: The hash function should reuse the same key.
    fn reset(&mut self, state: &Self::State);

    /// Returns the hash result.
    fn tag(&self) -> Block<Self>;
}

#[cfg(feature = "polyval")]
#[cfg_attr(docsrs, doc(cfg(feature = "polyval")))]
mod polyval {
    use polyhash::{Export, Polyval, PolyvalState, BLOCK_SIZE};
    use typenum::U16;

    use super::Poly;
    use crate::block::{Block, BlockSize};

    impl BlockSize for Polyval {
        type BlockSize = U16;
    }

    impl Poly for Polyval {
        type State = PolyvalState;
        fn new(key: &Block<Self>) -> Self {
            // `key` is the output of a block cipher, so the
            // likelihood that `key` is zero is cryptographically
            // negligible.
            Polyval::new_unchecked(key.as_ref())
        }
        fn update(&mut self, blocks: &[Block<Self>]) {
            let blocks = Block::<Self>::into_chunks::<BLOCK_SIZE>(blocks);
            self.update_blocks(blocks);
        }
        fn update_padded(&mut self, blocks: &[u8]) {
            self.update_padded(blocks)
        }
        fn tag(&self) -> Block<Self> {
            let tag: [u8; 16] = self.current_tag().into();
            tag.into()
        }
        fn export(&self) -> Self::State {
            Export::export(self)
        }
        fn reset(&mut self, state: &Self::State) {
            Export::reset(self, state)
        }
    }
}
