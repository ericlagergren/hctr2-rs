//! Little-endian blocks for Threefish, MHASH and the ELK register.

use core::ops::BitXor;

#[derive(Clone, Copy)]
pub(crate) struct Block<const W: usize>(pub(crate) [u64; W]);

impl<const W: usize> BitXor for Block<W> {
    type Output = Self;

    fn bitxor(mut self, rhs: Self) -> Self {
        for (dst, src) in self.0.iter_mut().zip(rhs.0) {
            *dst ^= src;
        }
        self
    }
}

impl<const W: usize> Block<W> {
    pub(crate) const ZERO: Self = Self([0; W]);

    pub(crate) fn integer(low: u64) -> Self {
        let mut block = Self::ZERO;
        block.0[0] = low;
        block
    }

    // All callers supply one whole block.
    pub(crate) fn load(bytes: &[u8]) -> Self {
        let mut block = Self::ZERO;
        for (word, chunk) in block.0.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *word = u64::from_le_bytes(*chunk);
        }
        block
    }

    pub(crate) fn bytes<const N: usize>(self) -> [u8; N] {
        let mut out = [0; N];
        for (chunk, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(self.0) {
            *chunk = word.to_le_bytes();
        }
        out
    }

    // §4.3.1. For each bit of the multiplier, add the selected
    // multiplicand and divide by x. After n steps the factor is x^-n.
    // The high limb of p(x) >> 1 contains all the reduction terms.
    pub(crate) fn dot(self, key: Self) -> Self {
        let reduction = if W == 4 {
            (1 << 63) | (1 << 61) | (1 << 58) | (1 << 53)
        } else {
            (1 << 63) | (1 << 61) | (1 << 58) | (1 << 55)
        };
        let mut acc = Self::ZERO;
        for mut word in key.0 {
            for _ in 0..64 {
                let mask = (word & 1).wrapping_neg();
                word >>= 1;
                let low = acc.0[0] ^ (self.0[0] & mask);
                let mut carry = reduction & (low & 1).wrapping_neg();
                for (dst, src) in acc.0.iter_mut().zip(&self.0).rev() {
                    let sum = *dst ^ (src & mask);
                    *dst = (sum >> 1) ^ carry;
                    carry = sum << 63;
                }
            }
        }
        acc
    }

    // §4.4, one position per step. Use the reciprocal of the
    // MHASH polynomial so reduction affects only the low limb.
    pub(crate) fn advance(&mut self) {
        let mut carry = 0;
        for limb in &mut self.0 {
            let high = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = high;
        }
        let feedback = if W == 4 { 0x425 } else { 0x125 };
        self.0[0] ^= feedback & carry.wrapping_neg();
    }

    // §4.3.1, H_key(A, M). A is either one digest or the empty string.
    pub(crate) fn hash<const N: usize>(self, tweak: Option<Self>, message: &[u8]) -> Self {
        let (blocks, rest) = message.as_chunks::<N>();
        let header = if tweak.is_some() { (N as u64) << 4 } else { 0 };
        let mut acc = Self::integer(header | 2 | u64::from(!rest.is_empty())).dot(self);
        if let Some(t) = tweak {
            acc = (acc ^ t).dot(self);
        }
        for block in blocks {
            acc = (acc ^ Self::load(block)).dot(self);
        }
        if !rest.is_empty() {
            let mut padded = [0; N];
            let (data, pad) = padded.split_at_mut(rest.len());
            data.copy_from_slice(rest);
            if let Some(byte) = pad.first_mut() {
                *byte = 1;
            }
            acc = (acc ^ Self::load(&padded)).dot(self);
        }
        acc
    }
}

// SHA3-n(A || bin_nu(tau)). The 9- or 10-bit suffix ends mid-byte,
// so absorb its remaining bits together with SHA-3's delimited suffix.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "pos stays below the 72- or 136-byte rate, within the 200-byte Keccak state"
)]
pub(crate) fn tweak<const W: usize>(ad: &[u8], tag_len: usize) -> Block<W> {
    let (rate, extra) = if W == 4 { (136, 1) } else { (72, 2) };
    let mut state = [0u64; 25];
    let mut chunks = ad.chunks_exact(rate);
    for chunk in &mut chunks {
        for (word, bytes) in state.iter_mut().zip(chunk.as_chunks::<8>().0) {
            *word ^= u64::from_le_bytes(*bytes);
        }
        keccak::f1600(&mut state);
    }

    let tau = (tag_len as u64) << 3;
    let mut pos = 0;
    for byte in chunks.remainder().iter().copied().chain([tau as u8]) {
        state[pos / 8] ^= u64::from(byte) << ((pos % 8) * 8);
        pos += 1;
        if pos == rate {
            keccak::f1600(&mut state);
            pos = 0;
        }
    }
    let suffix = (tau >> 8) | (0x06 << extra);
    state[pos / 8] ^= suffix << ((pos % 8) * 8);
    state[rate / 8 - 1] ^= 1 << 63;
    keccak::f1600(&mut state);
    let mut out = Block::ZERO;
    for (dst, src) in out.0.iter_mut().zip(state) {
        *dst = src;
    }
    out
}
