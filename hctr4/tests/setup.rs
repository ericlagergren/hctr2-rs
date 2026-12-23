//! Independent AES-192 answers using OpenSSL AES and direct polynomial
//! arithmetic. The two keys share their first 16 bytes.

use hctr4::{Error, Hctr4Aes192};
use hex_literal::hex;

#[test]
fn rekey_and_counter_batches() -> Result<(), Error> {
    let tweak = [0xa5; 16];
    let first_key = core::array::from_fn(|i| i as u8);
    let mut second_key = first_key;
    second_key[23] ^= 0x80;
    let first = Hctr4Aes192::new(&first_key);
    let second = Hctr4Aes192::new(&second_key);

    // Check the minimum length, then both sides of the eight-counter
    // AES-NI batch boundary. Alternate schedules to exercise reuse.
    for (cipher, size, head, tail) in [
        (
            &first,
            32,
            hex!("1a4a9fa9cdddd4a305583e0596dd7c5d"),
            hex!("400a17566fd77963573501ddfc994462"),
        ),
        (
            &second,
            32,
            hex!("ccc332184bce6ac4bd2bc893c25fd14a"),
            hex!("a32a54a917de953de5f8a7dfcecc087d"),
        ),
        (
            &first,
            159,
            hex!("794c4f0f926a20331b07b0ebe8c24c22"),
            hex!("2221a6532581babe35b2de19e306accc"),
        ),
        (
            &second,
            160,
            hex!("dd00b58c70aabb300fdbfe5fdf99d08a"),
            hex!("9fdaad15b6fec3f90e948c5e9eae3e4f"),
        ),
        (
            &first,
            161,
            hex!("21810e218bf6f77cda18ef49e8639bc2"),
            hex!("849638b0fea4b85f907d82b600a027b3"),
        ),
        (
            &second,
            289,
            hex!("dfc2ef34804eacfa6861c338eb4a2230"),
            hex!("12c3bfdcf5c19c1574e575e4b9584838"),
        ),
    ] {
        let mut data = vec![0x5a; size];
        cipher.seal_in_place(&mut data, &tweak)?;
        assert_eq!(data.first_chunk(), Some(&head));
        assert_eq!(data.last_chunk(), Some(&tail));
        cipher.open_in_place(&mut data, &tweak)?;
        assert_eq!(data, vec![0x5a; size]);
    }
    Ok(())
}
