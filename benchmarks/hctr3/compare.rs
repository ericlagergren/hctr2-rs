//! Single-thread hot-buffer benchmarks. Run with run.sh.
use std::hint::black_box;
use std::time::Instant;

fn sample(f: &mut dyn FnMut(), n: usize) -> f64 {
    let start = Instant::now();
    for _ in 0..n {
        f();
    }
    start.elapsed().as_secs_f64() * 1e9 / n as f64
}

fn measure(bits: usize, op: &str, size: usize, mut cases: [&mut dyn FnMut(); 5]) {
    let mut counts = [16; 5];
    for (f, n) in cases.iter_mut().zip(&mut counts) {
        while sample(f, *n) * (*n as f64) < 2e6 {
            *n *= 2;
        }
    }
    // Each implementation takes each position equally often in both
    // directions, including when a sample is slow. Keep all observations.
    let mut times = [[0.0; 20]; 5];
    for round in 0..20 {
        for j in 0..5 {
            let i = (round + if round % 2 == 0 { j } else { 4 - j }) % 5;
            times[i][round] = sample(cases[i], counts[i]);
        }
    }
    let names = ["hctr2", "original3", "hctr3", "hctr4", "proposed4"];
    for (name, mut samples) in names.into_iter().zip(times) {
        let raw = samples.map(|v| format!("{v:.3}")).join(",");
        samples.sort_by(f64::total_cmp);
        let median = (samples[9] + samples[10]) / 2.0;
        println!("BENCH,{bits},{op},{size},{name},{median:.3},{raw}");
    }
}

macro_rules! compare {
    ($two:ident, $three:ident, $four:ident, $len:literal) => {{
        let bits = $len * 8;
        let key = [0x42; $len];
        measure(
            bits,
            "setup",
            0,
            [
                &mut || {
                    black_box(hctr2::$two::new(black_box(&key)));
                },
                &mut || {
                    black_box(original3::$three::new(black_box(&key)));
                },
                &mut || {
                    black_box(hctr3::$three::new(black_box(&key)));
                },
                &mut || {
                    black_box(hctr4::$four::new(black_box(&key)));
                },
                &mut || {
                    black_box(proposed4::$four::new(black_box(&key)));
                },
            ],
        );
        let mut two = hctr2::$two::new(&key);
        let old = original3::$three::new(&key);
        let new = hctr3::$three::new(&key);
        let four = hctr4::$four::new(&key);
        let proposed = proposed4::$four::new(&key);
        for size in [32, 64, 255, 512, 4096, 16384] {
            let mut a = vec![0x5a; size];
            let mut b = a.clone();
            let mut c = a.clone();
            let mut d = a.clone();
            let mut e = a.clone();
            old.seal_in_place(&mut b, &key).unwrap();
            new.seal_in_place(&mut c, &key).unwrap();
            four.seal_in_place(&mut d, &key).unwrap();
            proposed.seal_in_place(&mut e, &key).unwrap();
            assert_eq!(b, c);
            assert_eq!(d, e);
            new.open_in_place(&mut c, &key).unwrap();
            assert_eq!(a, c);
            for buf in [&mut b, &mut d, &mut e] {
                buf.copy_from_slice(&a);
            }
            macro_rules! run {
                ($op:ident) => {{
                    let [mut ta, mut tb, mut tc, mut td, mut te] = [0u128; 5];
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
                            &mut || {
                                td += 1;
                                four.$op(black_box(&mut d), black_box(&td.to_le_bytes()))
                                    .unwrap();
                            },
                            &mut || {
                                te += 1;
                                proposed
                                    .$op(black_box(&mut e), black_box(&te.to_le_bytes()))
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
    compare!(Hctr2Aes128, Hctr3Aes128, Hctr4Aes128, 16);
    compare!(Hctr2Aes192, Hctr3Aes192, Hctr4Aes192, 24);
    compare!(Hctr2Aes256, Hctr3Aes256, Hctr4Aes256, 32);
}
