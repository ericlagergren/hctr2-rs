//! The [HCTR2] length-preserving encryption algorithm.
//!
//! HCTR2 is a tweakable super-pseudorandom permutation designed
//! for situations where the length of the ciphertext must
//! exactly match the length of the plaintext, like disk
//! encryption.
//!
//! This crate provides the standard AES-based instantiations by
//! default. It also provides opt-in support for custom block
//! ciphers and reduction polynomials.
//!
//! # Examples
//!
//! ```rust
//! # #[cfg(feature = "aes")]
//! # {
//! use hctr2::Hctr2Aes128;
//!
//! let mut hctr = Hctr2Aes128::new(&[
//!     0x74, 0xf9, 0x8f, 0x60, 0x78, 0x6a, 0xbf, 0xa8,
//!     0x5b, 0x0b, 0xbb, 0xa0, 0x59, 0xe0, 0xf9, 0x1e,
//! ]);
//! let mut data = [
//!     0x6b, 0x26, 0x83, 0x7b, 0xdc, 0x1c, 0x58, 0x3d,
//!     0xc1, 0x42, 0xc6, 0xab, 0x7b, 0x3f, 0x43, 0xb0,
//! ];
//! hctr.seal_in_place(&mut data, &[]).unwrap();
//! let want = [
//!     0xdd, 0x05, 0xa8, 0xae, 0x51, 0xf1, 0xe8, 0x21,
//!     0x2f, 0xd6, 0xc3, 0x3b, 0x94, 0x67, 0x03, 0x6d,
//! ];
//! assert_eq!(data, want);
//! # }
//! ```
//!
//! # Features
//!
//! - `aes`: Enable the standard HCTR2 instantiations with
//!   AES-128, AES-192, and AES-256 (enabled by default).
//! - `hazmat`: Enable cryptographically dangerous features.
//! - `polyval`: Enable POLYVAL support. (Enabled by `aes`.)
//! - `soft`: Force software implementations where possible. (Note:
//!   on x86/x86_64/aarch64, forcing software AES rounds in the
//!   `aes` crate also requires `RUSTFLAGS="--cfg aes_force_soft"`.)
//! - `std`: Enable `std` support.
//! - `zeroize`: Enable [`zeroize`] support.
//!
//! [HCTR2]: https://eprint.iacr.org/2021/1441
//! [`zeroize`]: https://docs.rs/zeroize/latest/zeroize/

#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(not(any(test, doctest, feature = "std")), no_std)]

mod aes;
#[cfg_attr(not(feature = "hazmat"), allow(dead_code))]
mod block;
pub mod hazmat;
#[cfg_attr(not(feature = "hazmat"), allow(dead_code))]
mod hctr;
#[cfg_attr(not(feature = "hazmat"), allow(dead_code))]
mod poly;
#[cfg_attr(not(feature = "hazmat"), allow(dead_code))]
mod stream;
mod tests;
#[cfg_attr(not(feature = "hazmat"), allow(dead_code))]
mod util;
#[cfg_attr(not(feature = "hazmat"), allow(dead_code))]
mod xctr;

#[cfg(feature = "aes")]
#[cfg_attr(docsrs, doc(cfg(feature = "aes")))]
pub use aes::{Hctr2Aes128, Hctr2Aes192, Hctr2Aes256};

pub use crate::hctr::Error;
