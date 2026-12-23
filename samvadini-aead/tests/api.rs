//! Authentication, buffer contracts and Mini/Core dispatch.

use samvadini_aead::{Error, Samvadini256, Samvadini512};

macro_rules! profile {
    ($name:ident, $cipher:ident, $size:literal) => {
        mod $name {
            use super::{$cipher, Error};

            type Cipher = $cipher;
            const N: usize = $size;
            const KEY: [u8; N] = [0x37; N];

            #[test]
            fn tag_sizes_and_dispatch() -> Result<(), Error> {
                let default = Cipher::new(&KEY);
                assert_eq!(default.tag_len(), N);
                for tag in 16..=N {
                    let cipher = Cipher::with_tag_len(&KEY, tag)?;
                    assert_eq!(cipher.tag_len(), tag);
                    let boundary = (2 * N).checked_sub(tag).ok_or(Error::InvalidLength)?;
                    for len in [N, boundary, boundary.saturating_add(1), 2 * N, 3 * N + 7] {
                        let mut data = vec![0x55; len.saturating_add(tag)];
                        let msg = vec![0x55; len];
                        cipher.seal_in_place(&mut data, b"")?;
                        if tag == N {
                            let mut reference = vec![0; len.saturating_add(tag)];
                            default.seal(&mut reference, &msg, b"")?;
                            assert_eq!(reference, data);
                        }
                        assert_eq!(cipher.open_in_place(&mut data, b"")?, msg);
                    }
                }
                Ok(())
            }

            fn rejects(cipher: &Cipher, data: &[u8], ad: &[u8]) {
                let mut input = data.to_vec();
                let mut output = vec![0x59; data.len()];
                assert_eq!(
                    cipher.open_in_place(&mut input, ad),
                    Err(Error::Authentication)
                );
                assert_eq!(input, data);
                assert_eq!(
                    cipher.open(&mut output, data, ad),
                    Err(Error::Authentication)
                );
                assert!(output.iter().all(|&b| b == 0x59));
            }

            #[test]
            fn authentication_before_output() -> Result<(), Error> {
                let cipher = Cipher::with_tag_len(&KEY, 16)?;
                let wrong_key = Cipher::with_tag_len(&[0x38; N], 16)?;
                let wrong_tag_len = Cipher::with_tag_len(&KEY, 17)?;
                for len in [2 * N - 16, 2 * N + 3] {
                    let mut data = vec![0x9a; len.saturating_add(16)];
                    cipher.seal_in_place(&mut data, b"ad")?;
                    rejects(&cipher, &data, b"ad\0");
                    rejects(&wrong_key, &data, b"ad");
                    rejects(&wrong_tag_len, &data, b"ad");
                    let mut short = data.clone();
                    short.pop();
                    rejects(&cipher, &short, b"ad");
                    for i in 0..data.len() {
                        let mut changed = data.clone();
                        if let Some(byte) = changed.get_mut(i) {
                            *byte ^= 1;
                        }
                        rejects(&cipher, &changed, b"ad");
                    }
                }
                Ok(())
            }

            #[test]
            fn buffer_contracts() -> Result<(), Error> {
                for bad in [0, 1, 15, N + 1, usize::MAX] {
                    assert_eq!(
                        Cipher::with_tag_len(&KEY, bad).err(),
                        Some(Error::InvalidLength)
                    );
                }
                let cipher = Cipher::new(&KEY);
                let plain = [0x13; N];
                let mut dst = [0x77; 2 * N + 1];
                let mut short = [0xa5; 2 * N - 1];
                let invalid = Err(Error::InvalidLength);
                assert_eq!(cipher.seal_in_place(&mut short, b""), invalid);
                assert_eq!(
                    cipher.open_in_place(&mut short, b"").err(),
                    Some(Error::InvalidLength)
                );
                assert_eq!(cipher.seal(&mut short, &plain, b""), invalid);
                assert_eq!(short, [0xa5; 2 * N - 1]);
                assert_eq!(cipher.seal(&mut dst, &[0; N - 1], b""), invalid);
                assert_eq!(cipher.open(&mut dst, &short, b""), invalid);
                assert_eq!(cipher.open(&mut dst, &[], b""), invalid);
                assert_eq!(dst, [0x77; 2 * N + 1]);
                cipher.seal(&mut dst, &plain, b"")?;
                let (record, guard) = dst.split_at(2 * N);
                assert_eq!(guard, [0x77]);
                let mut small = [0x93; N - 1];
                assert_eq!(cipher.open(&mut small, record, b""), invalid);
                assert_eq!(small, [0x93; N - 1]);
                let mut out = [0xa5; N + 1];
                cipher.open(&mut out, record, b"")?;
                assert_eq!(out.split_at(N), (plain.as_slice(), &[0xa5][..]));
                Ok(())
            }
        }
    };
}

profile!(n256, Samvadini256, 32);
profile!(n512, Samvadini512, 64);
