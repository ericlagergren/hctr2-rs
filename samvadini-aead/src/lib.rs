//! [Samvadini-AEAD] with Threefish, SHA-3, MHASH and ELK.
//!
//! These experimental, unaudited profiles use a dedicated key and a
//! fixed tag length per instance. Encryption is deterministic. Repeating
//! a plaintext and associated data under the same key reveals equality.
//! Include a unique record identifier in the associated data if needed.
//!
//! The combined output is ciphertext followed by the tag. In-place
//! sealing takes a buffer with space already reserved for that tag.
//! All errors leave the destination unchanged.
//!
//! ```
//! use samvadini_aead::Samvadini256;
//!
//! let cipher = Samvadini256::new(&[0x42; 32]); // example key only
//! let mut record = [0u8; 64 + Samvadini256::BLOCK_SIZE];
//! record[..64].fill(0x17);
//! cipher.seal_in_place(&mut record, b"record 1")?;
//! let message = cipher.open_in_place(&mut record, b"record 1")?;
//! assert_eq!(message, &[0x17; 64]);
//! # Ok::<(), samvadini_aead::Error>(())
//! ```
//!
//! [Samvadini-AEAD]: https://csrc.nist.gov/files/pubs/sp/800/197/iprd/docs/3_samvadini.pdf#page=18

#![no_std]
#![forbid(unsafe_code)]

use core::fmt;

use threefish::{Threefish256, Threefish512};

mod block;
mod mode;

use mode::Mode;

/// An error returned by a Samvadini operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid tag length, short message or insufficient output space.
    InvalidLength,
    /// The ciphertext, tag, associated data or key did not match.
    Authentication,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLength => "invalid input or output length",
            Self::Authentication => "authentication failed",
        })
    }
}

impl core::error::Error for Error {}

macro_rules! impl_samvadini {
    ($name:ident, $cipher:ty, $words:literal, $bytes:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone)]
        pub struct $name(Mode<$cipher, $words, $bytes>);

        impl $name {
            /// Key size, minimum plaintext size and maximum tag size in bytes.
            pub const BLOCK_SIZE: usize = $bytes;

            /// Expands a key for full-block tags.
            pub fn new(key: &[u8; $bytes]) -> Self {
                Self(Mode::new(key, $bytes))
            }

            /// Sets a protocol-defined tag size from 16 bytes through one block.
            /// Shorter tags reduce commitment security. Never infer the size
            /// from an untrusted ciphertext.
            pub fn with_tag_len(key: &[u8; $bytes], tag_len: usize) -> Result<Self, Error> {
                if !(16..=$bytes).contains(&tag_len) {
                    return Err(Error::InvalidLength);
                }
                Ok(Self(Mode::new(key, tag_len)))
            }

            /// Number of bytes appended by encryption.
            pub fn tag_len(&self) -> usize {
                self.0.tag_len
            }

            /// Seals at least one block into the first `src.len() + self.tag_len()`
            /// bytes of `dst`, leaving any remaining bytes untouched.
            pub fn seal(&self, dst: &mut [u8], src: &[u8], ad: &[u8]) -> Result<(), Error> {
                if src.len() < Self::BLOCK_SIZE {
                    return Err(Error::InvalidLength);
                }
                let len = src
                    .len()
                    .checked_add(self.tag_len())
                    .ok_or(Error::InvalidLength)?;
                let out = dst.get_mut(..len).ok_or(Error::InvalidLength)?;
                out.split_at_mut(src.len()).0.copy_from_slice(src);
                self.seal_in_place(out, ad)
            }

            /// Authenticates a combined ciphertext and tag before writing
            /// the plaintext to the prefix of `dst`. Extra bytes are untouched.
            pub fn open(&self, dst: &mut [u8], src: &[u8], ad: &[u8]) -> Result<(), Error> {
                let len = self.0.message_len(src.len())?;
                let out = dst.get_mut(..len).ok_or(Error::InvalidLength)?;
                let verified = self.0.verify(src, ad)?;
                out.copy_from_slice(src.split_at(len).0);
                self.0.recover(out, verified)
            }

            /// Encrypts the plaintext prefix and overwrites the final
            /// `self.tag_len()` reserved bytes with the authentication tag.
            pub fn seal_in_place(&self, combined: &mut [u8], ad: &[u8]) -> Result<(), Error> {
                self.0.seal(combined, ad)
            }

            /// Authenticates and decrypts in place. Returns the plaintext
            /// prefix and leaves the trailing tag in the buffer.
            pub fn open_in_place<'a>(
                &self,
                combined: &'a mut [u8],
                ad: &[u8],
            ) -> Result<&'a mut [u8], Error> {
                let len = self.0.message_len(combined.len())?;
                let verified = self.0.verify(combined, ad)?;
                let out = combined.split_at_mut(len).0;
                self.0.recover(out, verified)?;
                Ok(out)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("tag_len", &self.tag_len())
                    .finish_non_exhaustive()
            }
        }

        #[cfg(feature = "zeroize")]
        impl zeroize::ZeroizeOnDrop for $name {}
    };
}

impl_samvadini!(
    Samvadini256,
    Threefish256,
    4,
    32,
    "Samvadini with Threefish-256 and SHA3-256."
);
impl_samvadini!(
    Samvadini512,
    Threefish512,
    8,
    64,
    "Samvadini with Threefish-512 and SHA3-512."
);
