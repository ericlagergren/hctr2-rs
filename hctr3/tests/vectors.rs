//! Known answers and buffer contracts for the public API.

use hctr3::{Error, Hctr3Aes128, Hctr3Aes192, Hctr3Aes256};
use hex_literal::hex;

fn sequence<const N: usize>() -> [u8; N] {
    core::array::from_fn(|i| i as u8)
}

// All inputs count upward from 00. AES-128 and AES-256 outputs were
// generated with jedisct1/zig-hctr2 at cb43117aa04102ba27fa3209bf525533e9009068.
// All three sizes were also computed independently with PyCryptodome AES,
// hashlib SHA-256 and polynomial long division for POLYVAL.
#[test]
fn one_block_and_empty_tweak() -> Result<(), Error> {
    let cipher = Hctr3Aes128::new(&sequence());
    let mut data = sequence::<16>();
    cipher.seal_in_place(&mut data, &[])?;
    assert_eq!(data, hex!("793eb31658de51b4ea1afd175b595cb6"));
    cipher.open_in_place(&mut data, &[])?;
    assert_eq!(data, sequence());
    Ok(())
}

#[test]
fn one_byte_tail_uses_seed() -> Result<(), Error> {
    let cipher = Hctr3Aes128::new(&sequence());
    let mut data = sequence::<17>();
    cipher.seal_in_place(&mut data, &[0])?;
    assert_eq!(data, hex!("522773d6a03b82edf6528e00d59818ef d3"));
    cipher.open_in_place(&mut data, &[0])?;
    assert_eq!(data, sequence());
    Ok(())
}

#[test]
fn aligned_tail_and_oversized_destination() -> Result<(), Error> {
    let cipher = Hctr3Aes192::new(&sequence());
    let plain = sequence::<48>();
    let tweak = sequence::<16>();
    let encrypted = hex!(
        "13d4b51122893a0d0c6d4f7f8754ea7b d7c877d276ed49aad69c768807285383
         149d3a5bd50662190d27a7bb32a384b7"
    );
    let mut dst = [0xa5; 51];
    cipher.seal(&mut dst, &plain, &tweak)?;
    assert_eq!(dst[..48], encrypted);
    assert_eq!(dst[48..], [0xa5; 3]);
    cipher.open(&mut dst, &encrypted, &tweak)?;
    assert_eq!(dst[..48], plain);
    assert_eq!(dst[48..], [0xa5; 3]);
    Ok(())
}

#[test]
fn partial_ninth_stream_block_and_long_tweak() -> Result<(), Error> {
    let cipher = Hctr3Aes256::new(&sequence());
    let mut data = sequence::<145>();
    let tweak = sequence::<65>();
    let expected = hex!(
        "2ec76b24f43bff56360cccd66de38a3e 413f2af7d471fae4774e9e44e27bf08a
         bf02de228a32383a409a770c9d9457e4 8c06d8175b0e49f975566a10b699f75e
         998b0248bcb5b25d80aae94ee2122bcb 14cef7a9294a049fd01b14146481ef8d
         3a97cdc2f0914f1d3688f9f9fc787a62 792a68127393c15b15100de27b029fcb
         dbd85cd25688bd952a931fd8a65114a0 9f"
    );
    cipher.seal_in_place(&mut data, &tweak)?;
    assert_eq!(data, expected);
    cipher.open_in_place(&mut data, &tweak)?;
    assert_eq!(data, sequence());
    Ok(())
}

#[test]
fn invalid_lengths_leave_outputs_unchanged() {
    let cipher = Hctr3Aes128::new(&sequence());
    let error = Err(Error::InvalidLength);
    let mut dst = [0xa5; 32];
    for len in 0..16 {
        let mut data = vec![0x55; len];
        assert_eq!(cipher.seal(&mut dst, &data, &[]), error);
        assert_eq!(cipher.open(&mut dst, &data, &[]), error);
        assert_eq!(cipher.seal_in_place(&mut data, &[]), error);
        assert_eq!(cipher.open_in_place(&mut data, &[]), error);
        assert_eq!(data, vec![0x55; len]);
        assert_eq!(dst, [0xa5; 32]);
    }
    assert_eq!(cipher.seal(&mut dst, &[0; 33], &[]), error);
    assert_eq!(cipher.open(&mut dst, &[0; 33], &[]), error);
    assert_eq!(dst, [0xa5; 32]);
}

// SHA-256 of the 420 ciphertexts per key size, concatenated in loop
// order. This retains the boundary cases without shipping a large fixture.
#[test]
fn interoperability() -> Result<(), Error> {
    use sha2::{Digest, Sha256};

    macro_rules! verify {
        ($cipher:ident, $expected:literal) => {{
            let cipher = $cipher::new(&sequence());
            let mut hash = Sha256::new();
            for n in [
                16, 17, 18, 23, 30, 31, 32, 33, 47, 48, 49, 63, 64, 65, 127, 128, 129, 143, 144,
                145, 161, 255, 256, 257, 511, 512, 513, 4095, 4096, 4097,
            ] {
                let plain: Vec<_> = (0u8..=255).cycle().take(n).collect();
                let mut data = vec![0; n];
                for t in [0, 1, 8, 15, 16, 17, 19, 32, 55, 56, 63, 64, 65, 256] {
                    let tweak: Vec<_> = (0u8..=255).take(t).collect();
                    cipher.seal(&mut data, &plain, &tweak)?;
                    hash.update(&data);
                    cipher.open_in_place(&mut data, &tweak)?;
                    assert_eq!(data, plain, "message length {n}, tweak length {t}");
                }
            }
            assert_eq!(<[u8; 32]>::from(hash.finalize()), hex!($expected));
        }};
    }

    verify!(
        Hctr3Aes128,
        "2c8fc28ad4184fc94f83a43c381377c70e1b11c39e356be227309639f0e97075"
    );
    verify!(
        Hctr3Aes192,
        "460b8a6dc8489efd3614e79597749abbaa836fd90b8076cdc082525ede14ecfd"
    );
    verify!(
        Hctr3Aes256,
        "2a4a7dbd05bd12a38da27b9cc09a77808e68595b3ea9143a76b600baf57aba5c"
    );
    Ok(())
}
