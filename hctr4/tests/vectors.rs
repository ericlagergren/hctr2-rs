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

#[test]
fn sector_boundaries() -> Result<(), Error> {
    // Independent model as above. The first block depends on both hash passes.
    let cipher = Hctr4Aes256::new(&sequence());
    let tweak = sequence::<16>();
    for (size, first, last) in [
        (
            128,
            hex!("29b7b9b97c775ef4db9533beaf13ebc1"),
            hex!("7fd8aad20ab448249f083eec06bb35a1"),
        ),
        (
            512,
            hex!("d7163cb683b3fa8a2768583bbe55f368"),
            hex!("54b2860ae225a8a898782ad37d7a0971"),
        ),
        (
            4096,
            hex!("b1f6f66aae98327f3bdf4a3e0bc0f6ec"),
            hex!("acec843fd09408c0c34bea4c82c4ab3b"),
        ),
        (
            4097,
            hex!("01a44b2bf86b3bce55a20d754a9742f6"),
            hex!("98a53dd79e7dc81ed582878c106d2ae9"),
        ),
    ] {
        let mut data = vec![0x5a; size];
        cipher.seal_in_place(&mut data, &tweak)?;
        assert_eq!(data.first_chunk(), Some(&first));
        assert_eq!(data.last_chunk(), Some(&last));
        cipher.open_in_place(&mut data, &tweak)?;
        assert_eq!(data, vec![0x5a; size]);
    }
    Ok(())
}

#[test]
fn short_hash_boundaries() -> Result<(), Error> {
    // First ciphertext blocks from the independent model. Check both the
    // full-tweak fast path and the zero padding of a partial seventh block.
    let cipher = Hctr4Aes128::new(&sequence());
    for (size, tweak_len, first) in [
        (64, 16, hex!("ec973e5ea15353eafb76154dcb46f13d")),
        (80, 16, hex!("252c18f608f5f5135d877c22d2170059")),
        (96, 16, hex!("d892d2197cc906c7d53da3936ce542c4")),
        (112, 16, hex!("12c2bfbf31805d092c3f84441fc8d747")),
        (113, 16, hex!("4e19dd4dd36bf1d81933512d71e67593")),
        (127, 16, hex!("ddae6c65e4baa30edbb074a7dede6309")),
        (241, 0, hex!("123685b72de686b7704c42699aadb1df")),
        (255, 17, hex!("98515335b1fb44dfcc9116f301217281")),
        (383, 16, hex!("d3fe8ebb69a2384fc51a579dba5d0b1f")),
    ] {
        let tweak = vec![0x66; tweak_len];
        let mut data = vec![0x53; size];
        cipher.seal_in_place(&mut data, &tweak)?;
        assert_eq!(data.first_chunk(), Some(&first));
        cipher.open_in_place(&mut data, &tweak)?;
        assert_eq!(data, vec![0x53; size]);
    }
    // Packed lengths still use the actual number of bits in the trailer.
    let mut tweak = [0x66; 16];
    tweak[15] = 1;
    let mut data = [0x53; 64];
    data[63] = 1;
    let plain = data;
    cipher.seal_bits_in_place(&mut data, 505, &tweak, 121)?;
    assert_eq!(data, hex!("ac7eb273f51da4072e06f284630b0a167ab6b9d88ed31dfe8927cde225dbf21be91d84da95fe18cc8ef63d3cd26dace4fc284f781b7ce2d9dc7fa1903373cb01"));
    cipher.open_bits_in_place(&mut data, 505, &tweak, 121)?;
    assert_eq!(data, plain);
    Ok(())
}
