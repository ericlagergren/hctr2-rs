use super::block::{Block, BlockSize, Blocks, Stride};

/// Sets z ^= x.
#[inline(always)]
pub(crate) fn xor_in_place(z: &mut [u8], x: &[u8]) {
    for (z, x) in z.iter_mut().zip(x) {
        *z ^= x;
    }
}

/// Sets z = x^y.
#[inline(always)]
pub(crate) fn xor_into(z: &mut [u8], x: &[u8], y: &[u8]) {
    for ((z, x), y) in z.iter_mut().zip(x).zip(y) {
        *z = x ^ y;
    }
}

/// Returns x^y.
#[inline(always)]
pub(crate) fn xor2<S: BlockSize>(x: &[u8], y: &Block<S>) -> Block<S> {
    let mut z = Block::<S>::default();
    for ((z, x), y) in z.iter_mut().zip(x).zip(y) {
        *z = x ^ y;
    }
    z
}

/// Returns v^x^y.
#[inline(always)]
pub(crate) fn xor3<S: BlockSize>(v: &Block<S>, x: &Block<S>, y: &Block<S>) -> Block<S> {
    let mut z = Block::<S>::default();
    for (((z, v), x), y) in z.iter_mut().zip(v).zip(x).zip(y) {
        *z = v ^ x ^ y;
    }
    z
}

/// Sets z = x^y.
#[inline(always)]
pub(crate) fn xor_block_into<S: BlockSize>(z: &mut [u8], x: &[u8], y: &Block<S>) {
    for ((z, x), y) in z.iter_mut().zip(x).zip(y) {
        *z = x ^ y;
    }
}

/// Sets z[i] = x[i]^y[i].
#[inline(always)]
pub(crate) fn xor_blocks_into<S: BlockSize + Stride>(
    z: &mut Blocks<S>,
    x: &Blocks<S>,
    y: &Blocks<S>,
) {
    for ((z, x), y) in z.iter_mut().zip(x).zip(y) {
        xor_into(z, x, y);
    }
}

/// Sets z[i] ^= x[i].
#[inline(always)]
pub(crate) fn xor_blocks_in_place<S: BlockSize + Stride>(z: &mut Blocks<S>, x: &Blocks<S>) {
    for (z, x) in z.iter_mut().zip(x) {
        xor_in_place(z, x);
    }
}
