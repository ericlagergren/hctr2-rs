//! [HCTR3] length-preserving encryption with AES, SHA-256 and POLYVAL.
//!
//! **HCTR3 does not authenticate ciphertext.** A modified ciphertext,
//! wrong key or wrong tweak can produce garbage without an error. Use a
//! dedicated key. Repeated inputs under the same key and tweak reveal
//! equality. This implementation has not been independently audited.
//!
//! Messages must contain at least 16 bytes. Tweaks may be empty and
//! must contain fewer than 2⁶¹ bytes. All errors leave output unchanged.
//!
//! ```
//! use hctr3::Hctr3Aes256;
//!
//! let cipher = Hctr3Aes256::new(&[0x42; 32]); // example key only
//! let tweak = 17u64.to_le_bytes();
//! let mut sector = [0u8; 4096];
//! cipher.seal_in_place(&mut sector, &tweak)?;
//! cipher.open_in_place(&mut sector, &tweak)?;
//! assert_eq!(sector, [0; 4096]);
//! # Ok::<(), hctr3::Error>(())
//! ```
//!
//! # AES profile
//!
//! The byte encoding follows [zig-hctr2] for AES-128 and AES-256. AES-192
//! extends that convention by taking the first 24 bytes of the two-block
//! derivation. See the README for the exact encoding.
//!
//! - `soft` selects software POLYVAL. For software AES as well, set
//!   `RUSTFLAGS='--cfg aes_backend="soft"'`.
//! - `zeroize` clears both AES schedules, the POLYVAL key and mask on drop.
//! - `std` enables standard library support in dependencies.
//!
//! [HCTR3]: https://csrc.nist.gov/files/pubs/sp/800/197/iprd/docs/3_samvadini.pdf#page=11
//! [zig-hctr2]: https://github.com/jedisct1/zig-hctr2/blob/cb43117aa04102ba27fa3209bf525533e9009068/src/hctr3.zig

#![no_std]
#![forbid(unsafe_code)]

use core::fmt;

use aes::cipher::KeyInit;

mod mode;
use mode::{Direction, Hctr3};

/// Invalid input to an HCTR3 operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The message or output buffer is too short, or the tweak is too long.
    InvalidLength,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid input length")
    }
}

impl core::error::Error for Error {}

macro_rules! impl_hctr3 {
    ($name:ident, $aes:ty, $enc:ty, $len:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone)]
        pub struct $name(Hctr3<$aes, $enc>);

        impl $name {
            /// Expands the master key and derives the stream key, hash key and mask.
            pub fn new(key: &[u8; $len]) -> Self {
                Self(Hctr3::new(<$aes>::new(key.into())))
            }

            /// Encrypts at least 16 bytes, leaving any extra bytes in `dst` unchanged.
            pub fn seal(&self, dst: &mut [u8], src: &[u8], tweak: &[u8]) -> Result<(), Error> {
                self.0.crypt_into(dst, src, tweak, Direction::Encrypt)
            }

            /// Decrypts without authentication, leaving any extra bytes in `dst` unchanged.
            pub fn open(&self, dst: &mut [u8], src: &[u8], tweak: &[u8]) -> Result<(), Error> {
                self.0.crypt_into(dst, src, tweak, Direction::Decrypt)
            }

            /// Encrypts at least 16 bytes in place.
            pub fn seal_in_place(&self, data: &mut [u8], tweak: &[u8]) -> Result<(), Error> {
                self.0.crypt(data, tweak, Direction::Encrypt)
            }

            /// Decrypts at least 16 bytes in place without authentication.
            pub fn open_in_place(&self, data: &mut [u8], tweak: &[u8]) -> Result<(), Error> {
                self.0.crypt(data, tweak, Direction::Decrypt)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        #[cfg(feature = "zeroize")]
        impl zeroize::ZeroizeOnDrop for $name {}
    };
}

impl_hctr3!(
    Hctr3Aes128,
    aes::Aes128,
    aes::Aes128Enc,
    16,
    "HCTR3 with AES-128."
);
impl_hctr3!(
    Hctr3Aes192,
    aes::Aes192,
    aes::Aes192Enc,
    24,
    "HCTR3 with the AES-192 extension."
);
impl_hctr3!(
    Hctr3Aes256,
    aes::Aes256,
    aes::Aes256Enc,
    32,
    "HCTR3 with AES-256."
);
