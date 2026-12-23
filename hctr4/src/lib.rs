//! The single-key AES–POLYVAL instance of [HCTR4], a length-preserving,
//! tweakable cipher. Both directions use only forward AES calls.
//!
//! **This cipher does not authenticate data.** Decryption with a wrong
//! key or tweak, or after tampering, can succeed and return garbage.
//! Use a dedicated key for HCTR4. This implementation has not been audited.
//!
//! # Example
//!
//! ```
//! use hctr4::Hctr4Aes256;
//!
//! let cipher = Hctr4Aes256::new(&[0x42; 32]); // example key only
//! let sector_number = 17u64.to_le_bytes();
//! let mut sector = [0u8; 4096];
//! cipher.seal_in_place(&mut sector, &sector_number)?;
//! cipher.open_in_place(&mut sector, &sector_number)?;
//! assert_eq!(sector, [0; 4096]);
//! # Ok::<(), hctr4::Error>(())
//! ```
//!
//! # Input format
//!
//! Messages must contain at least 256 bits and fewer than 2⁶⁴ + 128
//! bits. Tweaks may be empty and must contain fewer than 2⁵⁶ bits.
//! For the bit-oriented methods, pass exactly ⌈bits / 8⌉ bytes per
//! input, least significant bit first within each byte. Unused high
//! bits must be zero. Output has the same bit length and packing.
//! All errors leave the destination unchanged.
//!
//! # Features
//!
//! - `soft` selects software POLYVAL. To force software AES as well,
//!   set `RUSTFLAGS='--cfg aes_force_soft --cfg aes_backend="soft"'`.
//! - `zeroize` clears the AES and POLYVAL keys on drop.
//! - `std` enables standard library support in dependencies.
//!
//! [HCTR4]: https://opencryptology.org/2026/3529.pdf

#![no_std]
#![forbid(unsafe_code)]

use core::fmt;

use aes::cipher::KeyInit;
#[cfg(not(target_arch = "x86_64"))]
use aes::Aes192Enc;
#[cfg(target_arch = "x86_64")]
use mode::Aes192Enc;

mod mode;

use mode::{Hctr4, Side};

/// Invalid input to an HCTR4 operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// An input length is invalid or the destination is too short.
    InvalidLength,
    /// A packed input has nonzero unused high bits.
    InvalidPadding,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLength => "invalid input length",
            Self::InvalidPadding => "nonzero unused bits",
        })
    }
}

impl core::error::Error for Error {}

fn bits(bytes: &[u8]) -> u128 {
    (bytes.len() as u128) << 3
}

macro_rules! impl_hctr4 {
    ($name:ident, $aes:ty, $key_len:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone)]
        pub struct $name(Hctr4<$aes>);

        impl $name {
            /// Expands the AES key and derives the POLYVAL key.
            pub fn new(key: &[u8; $key_len]) -> Self {
                Self(Hctr4::new(<$aes>::new(key.into())))
            }

            /// Encrypts at least 32 bytes into the prefix of `dst`.
            /// Leaves bytes beyond `src.len()` unchanged.
            pub fn seal(&self, dst: &mut [u8], src: &[u8], tweak: &[u8]) -> Result<(), Error> {
                self.0.crypt_into(dst, src, tweak, Side::Plaintext)
            }

            /// Decrypts at least 32 bytes into the prefix of `dst` without
            /// authentication. Leaves bytes beyond `src.len()` unchanged.
            pub fn open(&self, dst: &mut [u8], src: &[u8], tweak: &[u8]) -> Result<(), Error> {
                self.0.crypt_into(dst, src, tweak, Side::Ciphertext)
            }

            /// Encrypts at least 32 bytes in place.
            pub fn seal_in_place(&self, data: &mut [u8], tweak: &[u8]) -> Result<(), Error> {
                self.seal_bits_in_place(data, bits(data), tweak, bits(tweak))
            }

            /// Decrypts at least 32 bytes in place without authentication.
            pub fn open_in_place(&self, data: &mut [u8], tweak: &[u8]) -> Result<(), Error> {
                self.open_bits_in_place(data, bits(data), tweak, bits(tweak))
            }

            /// Encrypts a [packed bit string](crate#input-format) in place.
            /// The ciphertext is exactly `data_bits` bits long.
            pub fn seal_bits_in_place(
                &self,
                data: &mut [u8],
                data_bits: u128,
                tweak: &[u8],
                tweak_bits: u128,
            ) -> Result<(), Error> {
                self.0
                    .crypt_bits(data, data_bits, tweak, tweak_bits, Side::Plaintext)
            }

            /// Decrypts a [packed bit string](crate#input-format) in place
            /// without authentication. The plaintext is exactly `data_bits` bits long.
            pub fn open_bits_in_place(
                &self,
                data: &mut [u8],
                data_bits: u128,
                tweak: &[u8],
                tweak_bits: u128,
            ) -> Result<(), Error> {
                self.0
                    .crypt_bits(data, data_bits, tweak, tweak_bits, Side::Ciphertext)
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

impl_hctr4!(Hctr4Aes128, aes::Aes128Enc, 16, "HCTR4 with AES-128.");
impl_hctr4!(Hctr4Aes192, Aes192Enc, 24, "HCTR4 with AES-192.");
impl_hctr4!(Hctr4Aes256, aes::Aes256Enc, 32, "HCTR4 with AES-256.");
