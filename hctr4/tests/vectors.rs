//! Known answers and input validation for the public API.

use hctr4::{Error, Hctr4Aes128, Hctr4Aes192, Hctr4Aes256};
use hex_literal::hex;

#[test]
fn appendix_e() -> Result<(), Error> {
    // Equations (72) and (73). The suffix and the tweak are each one bit.
    let cipher = Hctr4Aes128::new(&hex!("000102030405060708090a0b0c0d0e0f"));
    let plain = hex!("000102030405060708090a0b0c0d0e0f 101112131415161718191a1b1c1d1e1f 01");
    let encrypted = hex!("fe72d740fd5404024cf96b1083b731d3 8acd10b4b2b759a74f2adc257842e913 00");
    let mut data = plain;
    cipher.seal_bits_in_place(&mut data, 257, &[1], 1)?;
    assert_eq!(data, encrypted);
    cipher.open_bits_in_place(&mut data, 257, &[1], 1)?;
    assert_eq!(data, plain);
    Ok(())
}

// Additional vectors computed independently using OpenSSL AES and polynomial
// multiplication followed by 128 divisions by x modulo equation (27).
fn sequence<const N: usize>() -> [u8; N] {
    core::array::from_fn(|i| i as u8)
}

#[test]
fn minimum_and_empty_tweak() -> Result<(), Error> {
    let cipher = Hctr4Aes128::new(&sequence());
    let mut data = sequence::<32>();
    cipher.seal_in_place(&mut data, &[])?;
    assert_eq!(
        data,
        hex!("94baa631c34e6d652230416f9e87c87f 84141749fa54c200f5c35b4202840179")
    );
    cipher.open_in_place(&mut data, &[])?;
    assert_eq!(data, sequence());
    Ok(())
}

#[test]
fn aligned_inputs_and_oversized_destination() -> Result<(), Error> {
    let cipher = Hctr4Aes192::new(&sequence());
    let tweak = sequence::<16>();
    let plain = sequence::<48>();
    let encrypted = hex!(
        "1e3e4a8f81d6828723066c13ac6db8e4 426c8e4ae82c4bda0a68a9b114ae1b08
                          fbed7c70cc1baf5cf9d05dca0ba96399"
    );
    let mut dst = [0xaa; 51];
    cipher.seal(&mut dst, &plain, &tweak)?;
    assert_eq!(dst[..48], encrypted);
    assert_eq!(dst[48..], [0xaa; 3]);
    cipher.open(&mut dst, &encrypted, &tweak)?;
    assert_eq!(dst[..48], plain);
    assert_eq!(dst[48..], [0xaa; 3]);
    Ok(())
}

#[test]
fn ninth_counter_and_partial_tweak() -> Result<(), Error> {
    let cipher = Hctr4Aes256::new(&sequence());
    let tweak = sequence::<19>();
    let mut data = sequence::<161>();
    let encrypted = hex!(
        "4893815448b92e1cdac5936bbef6a3b4 08a7de6a3ad3ef29a2c662ab8da09142
         3cebbe1db6f95fb3885e392475ee6658 6da7d2c6d1be0f247e707cf6abf08d16
         3bf2f0f2f460fd6ee206f078eeb18b6a 3278efc05ca5d95ccc1c55b8b6f56b75
         f35c31590ae7a59e6258a197623ada92 51b4a21f2d5eaccb6c233d026ddd7063
         366ac8917d907b2a5489ff6e48c12d3a 9fbab4012e00e2d0304b22a9d14ce8a1 59"
    );
    cipher.seal_in_place(&mut data, &tweak)?;
    assert_eq!(data, encrypted);
    cipher.open_in_place(&mut data, &tweak)?;
    assert_eq!(data, sequence());
    Ok(())
}

#[test]
fn invalid_lengths_never_write() {
    let cipher = Hctr4Aes128::new(&sequence());
    let mut dst = [0xa5; 32];
    for len in 0..32 {
        let mut data = vec![0x55; len];
        assert_eq!(cipher.seal(&mut dst, &data, &[]), Err(Error::InvalidLength));
        assert_eq!(
            cipher.open_in_place(&mut data, &[]),
            Err(Error::InvalidLength)
        );
        assert_eq!(data, vec![0x55; len]);
    }
    assert_eq!(
        cipher.open(&mut dst, &[0; 33], &[]),
        Err(Error::InvalidLength)
    );
    assert_eq!(dst, [0xa5; 32]);
}

#[test]
fn reject_noncanonical_bits() {
    let cipher = Hctr4Aes256::new(&sequence());
    for (length, tweak, tweak_bits, error) in [
        (255, 1, 1, Error::InvalidLength),
        (256, 1, 1, Error::InvalidLength),
        (265, 1, 1, Error::InvalidLength),
        (257, 1, 0, Error::InvalidLength),
        (257, 1, 9, Error::InvalidLength),
        (264, 2, 1, Error::InvalidPadding),
        (257, 1, 1, Error::InvalidPadding),
        (u128::MAX, 1, 1, Error::InvalidLength),
    ] {
        let mut data = [0x80; 33];
        assert_eq!(
            cipher.seal_bits_in_place(&mut data, length, &[tweak], tweak_bits),
            Err(error)
        );
        assert_eq!(data, [0x80; 33]);
        assert_eq!(
            cipher.open_bits_in_place(&mut data, length, &[tweak], tweak_bits),
            Err(error)
        );
        assert_eq!(data, [0x80; 33]);
    }
}

#[test]
fn partial_byte_lengths_and_reuse() -> Result<(), Error> {
    let cipher = Hctr4Aes128::new(&sequence());
    for bits in 1..8u32 {
        let mut data = [0; 33];
        let length = 256 + u128::from(bits);
        cipher.seal_bits_in_place(&mut data, length, &[1], bits.into())?;
        assert_eq!(data[32] >> bits, 0);
        cipher.open_bits_in_place(&mut data, length, &[1], bits.into())?;
        assert_eq!(data, [0; 33]);
    }
    Ok(())
}

#[test]
fn debug_omits_keys() {
    let cipher = Hctr4Aes256::new(&sequence());
    assert_eq!(format!("{cipher:?}"), "Hctr4Aes256 { .. }");
}

#[cfg(feature = "zeroize")]
#[test]
fn zeroize_on_drop() {
    fn check<T: zeroize::ZeroizeOnDrop>() {}
    check::<Hctr4Aes128>();
    check::<Hctr4Aes192>();
    check::<Hctr4Aes256>();
}
