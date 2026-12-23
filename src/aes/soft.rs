//! Software implementation.

#![forbid(unsafe_code)]
#![cfg(any(
    feature = "soft",
    not(any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
        ),
        all(
            any(target_arch = "x86", target_arch = "x86_64"),
            target_feature = "sse2"
        ),
    ))
))]

pub(super) const fn supported() -> bool {
    true
}

pub(super) use super::generic::*;
