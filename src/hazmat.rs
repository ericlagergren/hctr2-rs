//! Low level cryptography.
//!
//! # ⚠️ Warning
//!
//! Do not use this module unless you know what you're doing.

#![cfg(feature = "hazmat")]
#![cfg_attr(docsrs, doc(cfg(feature = "hazmat")))]

pub use generic_array;
#[cfg(feature = "polyval")]
#[cfg_attr(docsrs, doc(cfg(feature = "polyval")))]
pub use polyhash::Polyval;
pub use typenum;

#[cfg(feature = "aes")]
#[cfg_attr(docsrs, doc(cfg(feature = "aes")))]
pub use super::aes::{Aes128, Aes192, Aes256};
pub use super::{
    block::{Block, BlockBackend, BlockCipher, BlockClosure, BlockSize, Blocks, Stride},
    hctr::{Cipher, Hctr2},
    poly::Poly,
    stream::{StreamBackend, StreamCipherCore, StreamClosure},
};

/// XCTR stream cipher mode.
pub mod xctr {
    pub use crate::xctr::*;
}
