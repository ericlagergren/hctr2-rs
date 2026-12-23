//! RustCrypto AES-192 on x86-64. Use the AES-NI forward schedule from
//! aes 0.8 to avoid the key expansion regression in 0.9.2 and eager
//! VAES round-key broadcasts in 0.9.4. Other key sizes stay on 0.9.

use super::{Cipher, Core, U16};
use aes08::cipher::{BlockBackend, BlockClosure, BlockEncrypt, BlockSizeUser, ParBlocks};

#[derive(Clone)]
pub(crate) struct Aes192Enc(aes08::Aes192Enc);

impl Aes192Enc {
    pub(crate) fn new(key: &[u8; 24]) -> Self {
        use aes08::cipher::KeyInit;
        Self(aes08::Aes192Enc::new(key.into()))
    }
}

impl Cipher for Aes192Enc {
    #[inline]
    fn hash_key(&self) -> [u8; 16] {
        let mut block = aes08::Block::default();
        self.0.encrypt_block(&mut block);
        block.into()
    }

    #[inline]
    fn apply(&self, core: Core<'_>) {
        self.0.encrypt_with_backend(core);
    }
}

impl BlockSizeUser for Core<'_> {
    type BlockSize = U16;
}

impl BlockClosure for Core<'_> {
    #[inline(always)]
    fn call<B: BlockBackend<BlockSize = U16>>(self, backend: &mut B) {
        self.run(
            backend,
            |b, x| b.proc_block_inplace(x),
            |b, x| b.proc_par_blocks_inplace(x),
            ParBlocks::<B>::default(),
        );
    }
}
