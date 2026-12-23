//! Fixed answers from the separate PySkein model in vectors.py.

use samvadini_aead::{Samvadini256, Samvadini512};

fn sequence(start: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| start.wrapping_add(i as u8)).collect()
}

#[test]
fn known_answers() -> Result<(), Box<dyn std::error::Error>> {
    for line in include_str!("vectors.txt").lines() {
        let mut fields = line.split_ascii_whitespace();
        let size: usize = fields.next().ok_or("missing block size")?.parse()?;
        let len = fields.next().ok_or("missing message length")?.parse()?;
        let ad_len = fields.next().ok_or("missing AD length")?.parse()?;
        let tag_len = fields.next().ok_or("missing tag length")?.parse()?;
        let expected = hex::decode(fields.next().ok_or("missing ciphertext")?)?;
        assert_eq!(fields.next(), None);
        let plain = sequence(32, len);
        let ad = sequence(128, ad_len);
        let mut data = vec![0xa5; expected.len()];
        let mut output = vec![0; len];

        macro_rules! check {
            ($cipher:ty) => {{
                let key = core::array::from_fn(|i| i as u8);
                let cipher = <$cipher>::with_tag_len(&key, tag_len)?;
                cipher.seal(&mut data, &plain, &ad)?;
                assert_eq!(data, expected, "{line}");
                cipher.open(&mut output, &expected, &ad)?;
                assert_eq!(output, plain);
                data.fill(0xba);
                data.split_at_mut(len).0.copy_from_slice(&plain);
                cipher.seal_in_place(&mut data, &ad)?;
                assert_eq!(data, expected);
                assert_eq!(cipher.open_in_place(&mut data, &ad)?, plain);
                assert_eq!(data.split_at(len).1, expected.split_at(len).1);
            }};
        }
        match size {
            32 => check!(Samvadini256),
            64 => check!(Samvadini512),
            _ => return Err("unknown profile".into()),
        }
    }
    Ok(())
}
