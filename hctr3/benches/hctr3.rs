//! In-place throughput with key setup outside the timed loop.
use core::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput};
use hctr3::{Hctr3Aes128, Hctr3Aes192, Hctr3Aes256};

fn bench(c: &mut Criterion) {
    macro_rules! measure {
        ($name:ident, $size:literal) => {{
            let mut group = c.benchmark_group(stringify!($name));
            let cipher = $name::new(&[0x42; $size]);
            for len in [16, 33, 512, 4096, 8192] {
                let mut buf = vec![0u8; len];
                let tweak = [0u8; 16];
                group.throughput(Throughput::Bytes(len as u64));
                group.bench_function(BenchmarkId::new("seal", len), |b| {
                    b.iter(|| {
                        let result = cipher.seal_in_place(black_box(&mut buf), black_box(&tweak));
                        assert!(result.is_ok());
                    });
                });
                group.bench_function(BenchmarkId::new("open", len), |b| {
                    b.iter(|| {
                        let result = cipher.open_in_place(black_box(&mut buf), black_box(&tweak));
                        assert!(result.is_ok());
                    });
                });
            }
            group.finish();
        }};
    }
    measure!(Hctr3Aes128, 16);
    measure!(Hctr3Aes192, 24);
    measure!(Hctr3Aes256, 32);
}

fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    bench(&mut criterion);
    criterion.final_summary();
}
