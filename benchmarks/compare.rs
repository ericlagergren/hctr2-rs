//! Interleaved, single-thread, hot-buffer measurements. Run via compare.sh.
use std::hint::black_box;
use std::time::Instant;

fn sample(f: &mut dyn FnMut(), n: usize) -> f64 {
    let start = Instant::now();
    for _ in 0..n {
        f();
    }
    start.elapsed().as_secs_f64() * 1e9 / n as f64
}

fn measure(bits: usize, op: &str, size: usize, mut cases: [&mut dyn FnMut(); 3]) {
    // Calibrate each implementation independently to at least 2 ms per sample.
    let mut counts = [16; 3];
    for (f, n) in cases.iter_mut().zip(&mut counts) {
        while sample(f, *n) * (*n as f64) < 2e6 {
            *n *= 2;
        }
    }
    let mut times = [[0.0; 18]; 3];
    for round in 0..18 {
        // Balance every order of the three implementations.
        for i in [
            [0, 1, 2],
            [2, 1, 0],
            [1, 2, 0],
            [0, 2, 1],
            [2, 0, 1],
            [1, 0, 2],
        ][round % 6]
        {
            times[i][round] = sample(cases[i], counts[i]);
        }
    }
    for (name, mut samples) in ["hctr2", "original", "hctr4"].into_iter().zip(times) {
        let raw = samples.map(|v| format!("{v:.2}")).join(",");
        samples.sort_by(f64::total_cmp);
        let median = (samples[8] + samples[9]) / 2.0;
        println!("BENCH,{bits},{op},{size},{name},{median:.2},{raw}");
    }
}

macro_rules! compare {
    ($ty2:ident, $ty4:ident, $len:literal) => {{
        let bits = $len * 8;
        println!(
            "KEY_BYTES,{bits},{},{}",
            std::mem::size_of::<original::$ty4>(),
            std::mem::size_of::<hctr4::$ty4>()
        );
        let key = [0x42; $len];
        measure(
            bits,
            "setup",
            0,
            [
                &mut || {
                    black_box(hctr2::$ty2::new(black_box(&key)));
                },
                &mut || {
                    black_box(original::$ty4::new(black_box(&key)));
                },
                &mut || {
                    black_box(hctr4::$ty4::new(black_box(&key)));
                },
            ],
        );
        let mut two = hctr2::$ty2::new(&key);
        let old = original::$ty4::new(&key);
        let new = hctr4::$ty4::new(&key);
        for size in [32, 48, 64, 80, 96, 112, 127, 255, 512, 4096, 16384] {
            let mut a = vec![0x5a; size];
            let mut b = a.clone();
            let mut c = a.clone();
            old.seal_in_place(&mut b, &key).unwrap();
            new.seal_in_place(&mut c, &key).unwrap();
            assert_eq!(b, c);
            new.open_in_place(&mut c, &key).unwrap();
            assert_eq!(a, c);
            b.copy_from_slice(&a);
            macro_rules! run {
                ($op:ident) => {{
                    let (mut ta, mut tb, mut tc) = (0u128, 0u128, 0u128);
                    measure(
                        bits,
                        stringify!($op),
                        size,
                        [
                            &mut || {
                                ta += 1;
                                two.$op(black_box(&mut a), black_box(&ta.to_le_bytes()))
                                    .unwrap();
                            },
                            &mut || {
                                tb += 1;
                                old.$op(black_box(&mut b), black_box(&tb.to_le_bytes()))
                                    .unwrap();
                            },
                            &mut || {
                                tc += 1;
                                new.$op(black_box(&mut c), black_box(&tc.to_le_bytes()))
                                    .unwrap();
                            },
                        ],
                    );
                }};
            }
            run!(seal_in_place);
            run!(open_in_place);
        }
    }};
}

fn main() {
    println!("BENCH,bits,operation,bytes,implementation,median_ns,samples_ns...");
    compare!(Hctr2Aes128, Hctr4Aes128, 16);
    compare!(Hctr2Aes192, Hctr4Aes192, 24);
    compare!(Hctr2Aes256, Hctr4Aes256, 32);
}
