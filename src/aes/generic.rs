#![forbid(unsafe_code)]

use core::array;

use aes::hazmat::{cipher_round, equiv_inv_cipher_round, inv_mix_columns, mix_columns};
use typenum::{U16, U8};

use crate::{
    block::{Block, BlockBackend, BlockSize, ByRef, Stride},
    util::{xor_block_into, xor_in_place},
};

const fn check_sizes<const K: usize, const N: usize>() {
    const { assert!((K == 16 && N == 11) || (K == 24 && N == 13) || (K == 32 && N == 15)) }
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
    pub fn new(key: &[u8; K]) -> Self {
        const { check_sizes::<K, N>() }

        let enc = AesEnc::<K, N>::new(key);
        let dec = AesDec::<K, N>::from_enc(&enc);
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
    keys: [Block<U16>; N],
}

impl<const K: usize, const N: usize> AesEnc<K, N> {
    fn new(key: &[u8; K]) -> Self {
        const { check_sizes::<K, N>() }

        let keys = expand_key(key);
        Self { keys }
    }

    fn encrypt_block(&self, dst: &mut Block<U16>, src: &Block<U16>) {
        const { check_sizes::<K, N>() }

        dst.copy_from_slice(src);
        self.encrypt_block_in_place(dst);
    }

    #[allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "N is 11, 13, or 15 per check_sizes."
    )]
    fn encrypt_block_in_place(&self, block: &mut Block<U16>) {
        const { check_sizes::<K, N>() }

        let block = aes::Block::from_mut_slice(block.as_mut_slice());

        add_round_key(block, aes::Block::from_slice(self.keys[0].as_slice()));
        for rk in &self.keys[1..self.keys.len() - 1] {
            cipher_round(block, aes::Block::from_slice(rk.as_slice()));
        }
        cipher_round(block, &aes::Block::default());
        // `cipher_round` applies `MixColumns`, so undo that
        // step.
        inv_mix_columns(block);
        add_round_key(
            block,
            aes::Block::from_slice(self.keys[self.keys.len() - 1].as_slice()),
        );
    }

    #[allow(
        clippy::arithmetic_side_effects,
        reason = "Counter fits in u128 for all valid slice lengths."
    )]
    pub fn apply_xctr_keystream(&self, dst: &mut [u8], src: &[u8], nonce: &Block<Self>) {
        const { check_sizes::<K, N>() }
        assert_eq!(dst.len(), src.len());

        let nonce = u128::from_le_bytes((*nonce).into());
        let (dst_head, dst_tail) = Block::<Self>::chunks_from_slice_mut(dst);
        let (src_head, src_tail) = Block::<Self>::chunks_from_slice(src);

        let mut ctr = 1u128;
        let mut ks = Block::<U16>::default();
        for (dst, src) in dst_head.iter_mut().zip(src_head) {
            ks.copy_from_slice(&(ctr ^ nonce).to_le_bytes());
            self.encrypt_block_in_place(&mut ks);
            xor_block_into::<Self>(dst, src, &ks);
            ctr += 1;
        }
        if !dst_tail.is_empty() {
            ks.copy_from_slice(&(ctr ^ nonce).to_le_bytes());
            self.encrypt_block_in_place(&mut ks);
            xor_block_into::<Self>(dst_tail, src_tail, &ks);
        }
        #[cfg(feature = "zeroize")]
        zeroize::Zeroize::zeroize(ks.as_mut_slice());
    }

    #[allow(
        clippy::arithmetic_side_effects,
        reason = "Counter fits in u128 for all valid slice lengths."
    )]
    pub fn apply_xctr_keystream_in_place(&self, data: &mut [u8], nonce: &Block<Self>) {
        const { check_sizes::<K, N>() }

        let nonce = u128::from_le_bytes((*nonce).into());
        let (head, tail) = Block::<Self>::chunks_from_slice_mut(data);

        let mut ctr = 1u128;
        let mut ks = Block::<U16>::default();
        for block in head {
            ks.copy_from_slice(&(ctr ^ nonce).to_le_bytes());
            self.encrypt_block_in_place(&mut ks);
            xor_in_place(block, &ks);
            ctr += 1;
        }
        if !tail.is_empty() {
            ks.copy_from_slice(&(ctr ^ nonce).to_le_bytes());
            self.encrypt_block_in_place(&mut ks);
            xor_in_place(tail, &ks);
        }
        #[cfg(feature = "zeroize")]
        zeroize::Zeroize::zeroize(ks.as_mut_slice());
    }
}

impl<const K: usize, const N: usize> Stride for AesEnc<K, N> {
    type Stride = U8;
}

impl<const K: usize, const N: usize> BlockSize for AesEnc<K, N> {
    type BlockSize = U16;
}

impl<const K: usize, const N: usize> BlockBackend for AesEnc<K, N> {
    fn proc_block(&self, dst: &mut Block<Self>, src: &Block<Self>) {
        const { check_sizes::<K, N>() }

        self.encrypt_block(dst, src)
    }

    fn proc_block_in_place(&self, block: &mut Block<Self>) {
        const { check_sizes::<K, N>() }

        self.encrypt_block_in_place(block)
    }
}

#[cfg(feature = "zeroize")]
impl<const K: usize, const N: usize> zeroize::ZeroizeOnDrop for AesEnc<K, N> {}

#[cfg(feature = "zeroize")]
impl<const K: usize, const N: usize> Drop for AesEnc<K, N> {
    fn drop(&mut self) {
        const { check_sizes::<K, N>() }

        for k in &mut self.keys {
            zeroize::Zeroize::zeroize(k.as_mut_slice());
        }
    }
}

/// - `K`: key size in bytes.
/// - `N`: number of round keys.
#[derive(Clone)]
#[repr(transparent)]
pub(super) struct AesDec<const K: usize, const N: usize> {
    keys: [Block<U16>; N],
}

impl<const K: usize, const N: usize> AesDec<K, N> {
    fn from_enc(enc: &AesEnc<K, N>) -> Self {
        const { check_sizes::<K, N>() }

        let keys = invert_enc_keys(&enc.keys);
        Self { keys }
    }

    fn decrypt_block(&self, dst: &mut Block<U16>, src: &Block<U16>) {
        const { check_sizes::<K, N>() }

        dst.copy_from_slice(src);
        self.decrypt_block_in_place(dst);
    }

    #[allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "N is 11, 13, or 15 per check_sizes."
    )]
    fn decrypt_block_in_place(&self, block: &mut Block<U16>) {
        const { check_sizes::<K, N>() }

        let block = aes::Block::from_mut_slice(block.as_mut_slice());

        add_round_key(block, aes::Block::from_slice(self.keys[0].as_slice()));
        for rk in &self.keys[1..self.keys.len() - 1] {
            equiv_inv_cipher_round(block, aes::Block::from_slice(rk.as_slice()));
        }
        equiv_inv_cipher_round(block, &aes::Block::default());
        // `equiv_inv_cipher_round` applies `InvMixColumns`, so
        // undo that step.
        mix_columns(block);
        add_round_key(
            block,
            aes::Block::from_slice(self.keys[self.keys.len() - 1].as_slice()),
        );
    }
}

impl<const K: usize, const N: usize> Stride for AesDec<K, N> {
    type Stride = U8;
}

impl<const K: usize, const N: usize> BlockSize for AesDec<K, N> {
    type BlockSize = U16;
}

impl<const K: usize, const N: usize> BlockBackend for AesDec<K, N> {
    fn proc_block(&self, dst: &mut Block<Self>, src: &Block<Self>) {
        const { check_sizes::<K, N>() }

        self.decrypt_block(dst, src)
    }

    fn proc_block_in_place(&self, block: &mut Block<Self>) {
        const { check_sizes::<K, N>() }

        self.decrypt_block_in_place(block)
    }
}

#[cfg(feature = "zeroize")]
impl<const K: usize, const N: usize> zeroize::ZeroizeOnDrop for AesDec<K, N> {}

#[cfg(feature = "zeroize")]
impl<const K: usize, const N: usize> Drop for AesDec<K, N> {
    fn drop(&mut self) {
        const { check_sizes::<K, N>() }

        for k in &mut self.keys {
            zeroize::Zeroize::zeroize(k.as_mut_slice());
        }
    }
}

const ROUND_CONSTS: [u32; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// AES key expansion (endian-independent).
///
/// - `K`: The length of the key in bytes.
/// - `N`: The length of the expanded key in 128-bit words.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "K and N are validated by check_sizes (N <= 15, so N * 4 <= 60)."
)]
fn expand_key<const K: usize, const N: usize>(key: &[u8; K]) -> [Block<U16>; N] {
    const { check_sizes::<K, N>() }

    let n_words = N * 4;
    let mut w = [0u32; 60];
    let (key_chunks, _) = key.as_chunks::<4>();
    for (dst, chunk) in w.iter_mut().zip(key_chunks) {
        *dst = u32::from_le_bytes(*chunk);
    }

    let nk = K / 4;
    let mut i = nk;
    while i < n_words {
        let mut temp = w[i - 1];
        if i.is_multiple_of(nk) {
            temp = sub_word(temp.rotate_right(8)) ^ ROUND_CONSTS[i / nk - 1];
        } else if nk > 6 && i % nk == 4 {
            temp = sub_word(temp);
        }
        w[i] = w[i - nk] ^ temp;
        i += 1;
    }

    let keys = array::from_fn(|r| {
        let mut block = Block::<U16>::default();
        let base = r * 4;
        block[0..4].copy_from_slice(&w[base].to_le_bytes());
        block[4..8].copy_from_slice(&w[base + 1].to_le_bytes());
        block[8..12].copy_from_slice(&w[base + 2].to_le_bytes());
        block[12..16].copy_from_slice(&w[base + 3].to_le_bytes());
        block
    });

    #[cfg(feature = "zeroize")]
    zeroize::Zeroize::zeroize(&mut w);

    keys
}

/// Invert AES round keys for decryption.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "N is 11, 13, or 15 and i < N."
)]
fn invert_enc_keys<const N: usize>(keys: &[Block<U16>; N]) -> [Block<U16>; N] {
    const { assert!(N == 11 || N == 13 || N == 15) }

    array::from_fn(|i| {
        if i == 0 {
            keys[N - 1]
        } else if i < N - 1 {
            let mut block = keys[N - 1 - i];
            inv_mix_columns(aes::Block::from_mut_slice(block.as_mut_slice()));
            block
        } else {
            keys[0]
        }
    })
}

/// Applies the sbox to each byte in `w0` (little-endian word).
#[allow(clippy::indexing_slicing, reason = "aes::Block has length 16.")]
fn sub_word(w0: u32) -> u32 {
    // w -> [w, w, w, w]
    let mut w = {
        let mut w = aes::Block::default();
        let bytes = w0.to_le_bytes();
        w[0..4].copy_from_slice(&bytes);
        w[4..8].copy_from_slice(&bytes);
        w[8..12].copy_from_slice(&bytes);
        w[12..16].copy_from_slice(&bytes);
        w
    };
    // enc = SubBytes(ShiftRows(w ^ 0))
    cipher_round(&mut w, &aes::Block::default());
    // `cipher_round` applies `MixColumns`, so undo that step.
    inv_mix_columns(&mut w);
    // result = enc[0]
    let res = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
    #[cfg(feature = "zeroize")]
    zeroize::Zeroize::zeroize(w.as_mut_slice());
    res
}

#[inline(always)]
fn add_round_key(block: &mut aes::Block, rk: &aes::Block) {
    for (x, y) in block.iter_mut().zip(rk) {
        *x ^= y;
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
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
                    [
                        u32::from_be_bytes(k[0..4].try_into().unwrap()),
                        u32::from_be_bytes(k[4..8].try_into().unwrap()),
                        u32::from_be_bytes(k[8..12].try_into().unwrap()),
                        u32::from_be_bytes(k[12..16].try_into().unwrap()),
                    ]
                })
                .collect()
        }
    }

    impl<const K: usize, const N: usize> AesDec<K, N> {
        fn round_keys(&self) -> Vec<u32> {
            self.keys
                .iter()
                .flat_map(|k| {
                    [
                        u32::from_be_bytes(k[0..4].try_into().unwrap()),
                        u32::from_be_bytes(k[4..8].try_into().unwrap()),
                        u32::from_be_bytes(k[8..12].try_into().unwrap()),
                        u32::from_be_bytes(k[12..16].try_into().unwrap()),
                    ]
                })
                .collect()
        }
    }

    #[test]
    fn test_expand_key_aes128() {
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

        let enc = AesEnc128::new(&KEY);
        let got = enc.round_keys();
        assert_eq!(got, ENC_WANT);

        let dec = AesDec128::from_enc(&enc);
        let got = dec.round_keys();
        assert_eq!(got, DEC_WANT);
    }

    #[test]
    fn test_crypt_fips197() {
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

            let enc = AesEnc128::new(&KEY);
            let dec = AesDec128::from_enc(&enc);
            let mut got = Block::<U16>::default();
            enc.encrypt_block(&mut got, &PT.into());
            assert_eq!(got.as_slice(), &CT, "AES-128 `encrypt_block`");
            dec.decrypt_block(&mut got, &CT.into());
            assert_eq!(got.as_slice(), &PT, "AES-128 `decrypt_block`");

            let mut got = PT.into();
            enc.encrypt_block_in_place(&mut got);
            assert_eq!(got.as_slice(), &CT, "AES-128 `encrypt_block_in_place`");
            dec.decrypt_block_in_place(&mut got);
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

            let enc = AesEnc192::new(&KEY);
            let dec = AesDec192::from_enc(&enc);
            let mut got = Block::<U16>::default();
            enc.encrypt_block(&mut got, &PT.into());
            assert_eq!(got.as_slice(), &CT, "AES-192 `encrypt_block`");
            dec.decrypt_block(&mut got, &CT.into());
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

            let enc = AesEnc256::new(&KEY);
            let dec = AesDec256::from_enc(&enc);
            let mut got = Block::<U16>::default();
            enc.encrypt_block(&mut got, &PT.into());
            assert_eq!(got.as_slice(), &CT, "AES-256 `encrypt_block`");
            dec.decrypt_block(&mut got, &CT.into());
            assert_eq!(got.as_slice(), &PT, "AES-256 `decrypt_block`");
        }
    }
}
