#![cfg(all(test, feature = "aes"))]
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::unwrap_used)]

use serde::Deserialize;

use crate::{
    aes::{Aes128, Aes192, Aes256},
    block::Block,
    hctr::Cipher,
    xctr::Xctr,
    Hctr2Aes128, Hctr2Aes192, Hctr2Aes256,
};

#[derive(Deserialize)]
#[allow(dead_code)]
struct TestVector {
    cipher: TestCipher,
    description: String,
    input: Input,
    #[serde(default, with = "hex::serde")]
    plaintext_hex: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    ciphertext_hex: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    hash_hex: Vec<u8>,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct Input {
    #[serde(with = "hex::serde")]
    key_hex: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    tweak_hex: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    message_hex: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    nonce_hex: Vec<u8>,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct TestCipher {
    cipher: String,
    block_cipher: Option<TestBlockCipher>,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct TestBlockCipher {
    cipher: String,
    lengths: Lengths,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct Lengths {
    block: usize,
    key: usize,
    nonce: usize,
}

macro_rules! xctr2_test {
    ($name:ident, $cipher:ty, $path:expr) => {
        #[test]
        fn $name() {
            const DATA: &str =
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/", $path));

            let vecs: Vec<TestVector> = serde_json::from_str(DATA).expect("should be valid JSON");
            for (i, v) in vecs.iter().enumerate() {
                let cipher =
                    <$cipher>::new(v.input.key_hex[..].try_into().expect("should not fail"));
                let nonce = Block::<$cipher>::from_slice(&v.input.nonce_hex);
                let plaintext = &v.plaintext_hex;
                let ciphertext = &v.ciphertext_hex;

                // Test generic Xctr stream implementation.
                let mut got = vec![42u8; plaintext.len()];
                Xctr::new(&cipher, nonce).apply_keystream(&mut got, plaintext);
                assert_eq!(&got, ciphertext, "#{i}: `Xctr::apply_keystream`");

                Xctr::new(&cipher, nonce).apply_keystream_in_place(&mut got);
                assert_eq!(&got, plaintext, "#{i}: `Xctr::apply_keystream_in_place`");

                // Test backend-specific Cipher XCTR implementation.
                let mut got = vec![42u8; plaintext.len()];
                cipher.apply_xctr_keystream(&mut got, plaintext, nonce);
                assert_eq!(&got, ciphertext, "#{i}: `Cipher::apply_xctr_keystream`");

                cipher.apply_xctr_keystream_in_place(&mut got, nonce);
                assert_eq!(
                    &got, plaintext,
                    "#{i}: `Cipher::apply_xctr_keystream_in_place`"
                );
            }
        }
    };
}
xctr2_test!(test_xctr2_aes128, Aes128, "XCTR_AES128.json");
xctr2_test!(test_xctr2_aes192, Aes192, "XCTR_AES192.json");
xctr2_test!(test_xctr2_aes256, Aes256, "XCTR_AES256.json");

macro_rules! hctr2_test {
    ($name:ident, $hctr:ty, $path:expr) => {
        #[test]
        fn $name() {
            const DATA: &str =
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/", $path));

            let vecs: Vec<TestVector> = serde_json::from_str(DATA).expect("should be valid JSON");
            for (i, v) in vecs.iter().enumerate() {
                let mut c = <$hctr>::new(v.input.key_hex[..].try_into().expect("should not fail"));
                let tweak = &v.input.tweak_hex;
                let plaintext = &v.plaintext_hex;
                let ciphertext = &v.ciphertext_hex;

                let mut got = vec![42u8; plaintext.len()];

                c.seal(&mut got, plaintext, tweak).expect("should not fail");
                assert_eq!(&got, ciphertext, "#{i}: `seal`");

                c.open(&mut got, ciphertext, tweak)
                    .expect("should not fail");
                assert_eq!(&got, plaintext, "#{i}: `open`");

                c.seal_in_place(&mut got, tweak).expect("should not fail");
                assert_eq!(&got, ciphertext, "#{i}: `seal_in_place`");

                c.open_in_place(&mut got, tweak).expect("should not fail");
                assert_eq!(&got, plaintext, "#{i}: `open_in_place`");
            }
        }
    };
}
hctr2_test!(test_hctr2_aes128, Hctr2Aes128, "HCTR2_AES128.json");
hctr2_test!(test_hctr2_aes192, Hctr2Aes192, "HCTR2_AES192.json");
hctr2_test!(test_hctr2_aes256, Hctr2Aes256, "HCTR2_AES256.json");

#[test]
fn test_hctr2_reused_cipher_varying_tweak_lengths() {
    let key = [0x42u8; 16];
    let mut reused = Hctr2Aes128::new(&key);

    // Exercise alternating block-aligned and non-aligned lengths,
    // varying tweak lengths, and same tweak length with different tweak contents.
    let lengths = [16usize, 17, 31, 32, 48, 64, 128, 129, 255, 256, 513];
    let tweaks: &[&[u8]] = &[
        &[],
        &[1u8; 8],
        &[9u8; 8],
        &[2u8; 16],
        &[7u8; 16],
        &[3u8; 25],
    ];

    for &len in &lengths {
        let plaintext: Vec<u8> = (0..len).map(|i| (i & 0xff) as u8).collect();
        for &tweak in tweaks {
            let mut fresh = Hctr2Aes128::new(&key);

            let mut ct_reused = vec![0u8; len];
            let mut ct_fresh = vec![0u8; len];
            reused.seal(&mut ct_reused, &plaintext, tweak).unwrap();
            fresh.seal(&mut ct_fresh, &plaintext, tweak).unwrap();
            assert_eq!(
                ct_reused,
                ct_fresh,
                "seal len={len} tweak_len={}",
                tweak.len()
            );

            let mut pt = vec![0u8; len];
            reused.open(&mut pt, &ct_reused, tweak).unwrap();
            assert_eq!(pt, plaintext, "open len={len} tweak_len={}", tweak.len());

            let mut in_place = plaintext.clone();
            reused.seal_in_place(&mut in_place, tweak).unwrap();
            assert_eq!(
                in_place,
                ct_fresh,
                "seal_in_place len={len} tweak_len={}",
                tweak.len()
            );
            reused.open_in_place(&mut in_place, tweak).unwrap();
            assert_eq!(
                in_place,
                plaintext,
                "open_in_place len={len} tweak_len={}",
                tweak.len()
            );
        }
    }
}

#[test]
fn test_hctr2_invalid_lengths_and_oversized_dst() {
    let mut c = Hctr2Aes128::new(&[0x11u8; 16]);

    // Too-short messages (< 16 bytes)
    for len in [0usize, 1, 15] {
        let src = vec![0u8; len];
        let mut dst = vec![0u8; 32];
        assert!(matches!(
            c.seal(&mut dst, &src, &[]),
            Err(crate::Error::InvalidLength)
        ));
        assert!(matches!(
            c.open(&mut dst, &src, &[]),
            Err(crate::Error::InvalidLength)
        ));
        let mut data = vec![0u8; len];
        assert!(matches!(
            c.seal_in_place(&mut data, &[]),
            Err(crate::Error::InvalidLength)
        ));
        assert!(matches!(
            c.open_in_place(&mut data, &[]),
            Err(crate::Error::InvalidLength)
        ));
    }

    // dst shorter than src
    let src = [0x22u8; 32];
    let mut short_dst = [0u8; 31];
    assert!(matches!(
        c.seal(&mut short_dst, &src, &[]),
        Err(crate::Error::InvalidLength)
    ));
    assert!(matches!(
        c.open(&mut short_dst, &src, &[]),
        Err(crate::Error::InvalidLength)
    ));

    // dst longer than src leaves trailing bytes untouched
    let mut big_dst = [0xAAu8; 48];
    c.seal(&mut big_dst, &src, b"tweak").unwrap();
    assert_eq!(&big_dst[32..], &[0xAAu8; 16]);

    let mut pt_dst = [0x55u8; 48];
    c.open(&mut pt_dst, &big_dst[..32], b"tweak").unwrap();
    assert_eq!(&pt_dst[..32], &src);
    assert_eq!(&pt_dst[32..], &[0x55u8; 16]);
}

#[test]
fn test_xctr_large_multi_stride_and_stream_core() {
    use crate::stream::StreamCipherCore;

    let cipher = Aes256::new(&[0x5Au8; 32]);
    let nonce = Block::<Aes256>::from([0xA5u8; 16]);

    // Empty input
    let mut empty = [];
    Xctr::new(&cipher, &nonce).apply_keystream(&mut empty, &[]);
    Xctr::new(&cipher, &nonce).apply_keystream_in_place(&mut empty);
    cipher.apply_xctr_keystream(&mut empty, &[], &nonce);
    cipher.apply_xctr_keystream_in_place(&mut empty, &nonce);

    // Multi-stride (> 8*16 = 128 bytes) with remainder blocks and partial tail
    for len in [1usize, 15, 16, 17, 127, 128, 129, 256, 513, 1039] {
        let pt: Vec<u8> = (0..len)
            .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
            .collect();
        let mut ct_generic = vec![0u8; len];
        let mut ct_simd = vec![0u8; len];

        Xctr::new(&cipher, &nonce).apply_keystream(&mut ct_generic, &pt);
        cipher.apply_xctr_keystream(&mut ct_simd, &pt, &nonce);
        assert_eq!(ct_generic, ct_simd, "XCTR mismatch at len={len}");

        let mut ip = pt.clone();
        cipher.apply_xctr_keystream_in_place(&mut ip, &nonce);
        assert_eq!(ip, ct_simd, "XCTR in-place mismatch at len={len}");
        cipher.apply_xctr_keystream_in_place(&mut ip, &nonce);
        assert_eq!(ip, pt, "XCTR round-trip mismatch at len={len}");
    }

    // StreamCipherCore incremental streaming matches one-shot keystream
    let mut one_shot = vec![0u8; 16 * 10];
    Xctr::new(&cipher, &nonce).apply_keystream_in_place(&mut one_shot);

    let mut stream = Xctr::new(&cipher, &nonce);
    let mut b0 = Block::<Aes256>::default();
    stream.write_keystream_block(&mut b0);
    let mut b1_to_9 = [Block::<Aes256>::default(); 9];
    stream.write_keystream_blocks(&mut b1_to_9);

    assert_eq!(b0.as_slice(), &one_shot[..16]);
    for (idx, blk) in b1_to_9.iter().enumerate() {
        let start = (idx + 1) * 16;
        assert_eq!(blk.as_slice(), &one_shot[start..start + 16]);
    }
}

#[test]
fn test_small_block_max_tweak_and_counter_exhaustion() {
    use typenum::U1;

    use crate::{
        block::{BlockBackend, BlockCipher, BlockClosure, BlockSize, Stride},
        hctr::Hctr2,
        poly::Poly,
    };

    #[derive(Clone)]
    struct DummyCipher;
    impl BlockSize for DummyCipher {
        type BlockSize = U1;
    }
    impl Stride for DummyCipher {
        type Stride = U1;
    }
    impl BlockBackend for DummyCipher {
        fn proc_block(&self, dst: &mut Block<Self>, src: &Block<Self>) {
            dst[0] = src[0] ^ 0x5A;
        }
        fn proc_block_in_place(&self, block: &mut Block<Self>) {
            block[0] ^= 0x5A;
        }
    }
    impl BlockCipher for DummyCipher {
        fn encrypt_with_backend(&self, f: impl BlockClosure<BlockSize = U1>) {
            f.call(&mut DummyCipher);
        }
        fn decrypt_with_backend(&self, f: impl BlockClosure<BlockSize = U1>) {
            f.call(&mut DummyCipher);
        }
    }
    impl Cipher for DummyCipher {}

    #[derive(Clone)]
    struct DummyPoly(u8);
    impl BlockSize for DummyPoly {
        type BlockSize = U1;
    }
    impl Poly for DummyPoly {
        type State = u8;
        fn new(key: &Block<Self>) -> Self {
            Self(key[0])
        }
        fn update(&mut self, blocks: &[Block<Self>]) {
            for b in blocks {
                self.0 ^= b[0];
            }
        }
        fn export(&self) -> u8 {
            self.0
        }
        fn reset(&mut self, state: &u8) {
            self.0 = *state;
        }
        fn tag(&self) -> Block<Self> {
            [self.0].into()
        }
    }

    // For BLOCK_SIZE = 1 (n = 8), MAX_TWEAK_SIZE = 2^(8-4) - 1 = 15.
    let mut h = Hctr2::<DummyCipher, DummyPoly>::new(DummyCipher);
    let mut data = [0x12u8; 4];
    assert!(h.seal_in_place(&mut data, &[0u8; 15]).is_ok());
    assert!(matches!(
        h.seal_in_place(&mut data, &[0u8; 16]),
        Err(crate::Error::InvalidLength)
    ));
}

#[test]
#[should_panic(expected = "XCTR counter overflow")]
fn test_xctr_counter_exhaustion_panics() {
    use typenum::U1;

    use crate::{
        block::{BlockBackend, BlockCipher, BlockClosure, BlockSize, Stride},
        stream::StreamCipherCore,
    };

    struct DummyCipher;
    impl BlockSize for DummyCipher {
        type BlockSize = U1;
    }
    impl Stride for DummyCipher {
        type Stride = U1;
    }
    impl BlockBackend for DummyCipher {
        fn proc_block(&self, dst: &mut Block<Self>, src: &Block<Self>) {
            dst[0] = src[0];
        }
        fn proc_block_in_place(&self, _block: &mut Block<Self>) {}
    }
    impl BlockCipher for DummyCipher {
        fn encrypt_with_backend(&self, f: impl BlockClosure<BlockSize = U1>) {
            f.call(&mut DummyCipher);
        }
        fn decrypt_with_backend(&self, f: impl BlockClosure<BlockSize = U1>) {
            f.call(&mut DummyCipher);
        }
    }

    // For U1, MAX_CTR = 255; generating 256 blocks must panic instead of wrapping.
    let mut x = Xctr::new(DummyCipher, &[0u8].into());
    let mut block = Block::<DummyCipher>::default();
    for _ in 0..256 {
        x.write_keystream_block(&mut block);
    }
}

#[test]
fn test_debug_redacts_secrets() {
    let key = [0xDEu8; 16];
    let h = Hctr2Aes128::new(&key);
    let dbg_h = format!("{h:?}");
    assert!(!dbg_h.contains("222"));
    assert!(!dbg_h.contains("de"));

    let a = Aes128::new(&key);
    let dbg_a = format!("{a:?}");
    assert!(!dbg_a.contains("222"));

    let x = Xctr::new(&a, &[0xBEu8; 16].into());
    let dbg_x = format!("{x:?}");
    assert!(dbg_x.contains("Xctr"));
    assert!(!dbg_x.contains("XctrCore"));
    assert!(!dbg_x.contains("190"));
}

#[cfg(feature = "zeroize")]
#[test]
fn test_zeroize_on_drop_bounds() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

    assert_zeroize_on_drop::<Hctr2Aes128>();
    assert_zeroize_on_drop::<Hctr2Aes192>();
    assert_zeroize_on_drop::<Hctr2Aes256>();
    assert_zeroize_on_drop::<Aes128>();
    assert_zeroize_on_drop::<Aes192>();
    assert_zeroize_on_drop::<Aes256>();
    assert_zeroize_on_drop::<Xctr<Aes128>>();
}
