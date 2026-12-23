//! Combined encryption and authenticated decryption with pre-expanded keys.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput};
use samvadini_aead::{Samvadini256, Samvadini512};

fn bench(c: &mut Criterion) {
    let ad = [0x41; 16];
    macro_rules! profile {
        ($cipher:ty, $size:literal) => {{
            let mut group = c.benchmark_group(stringify!($cipher));
            let cipher = <$cipher>::new(&[0x42; $size]);
            for size in [$size, $size + 1, 512, 4096] {
                let plain = vec![0x17; size];
                let mut sealed = vec![0; size + $size];
                let mut output = vec![0; size];
                assert!(cipher.seal(&mut sealed, &plain, &ad).is_ok());
                group.throughput(Throughput::Bytes(size as u64));
                group.bench_function(BenchmarkId::new("seal", size), |b| {
                    b.iter(|| {
                        assert!(cipher
                            .seal(black_box(&mut sealed), black_box(&plain), &ad)
                            .is_ok());
                    });
                });
                group.bench_function(BenchmarkId::new("open", size), |b| {
                    b.iter(|| {
                        assert!(cipher
                            .open(black_box(&mut output), black_box(&sealed), &ad)
                            .is_ok());
                    });
                });
            }
            group.finish();
        }};
    }
    profile!(Samvadini256, 32);
    profile!(Samvadini512, 64);
}

fn main() {
    let mut c = Criterion::default().configure_from_args();
    bench(&mut c);
    c.final_summary();
}
