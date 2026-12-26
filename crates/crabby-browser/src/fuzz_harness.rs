//! Seeded mutation fuzzing as tests (dependency-free; libFuzzer
//! would import C++). Deterministic xorshift mutations of seed
//! inputs through hostile-input parsers: assert no panic/abort.
fn rng(mut s: u64) -> impl FnMut() -> u64 {
    move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    }
}
pub fn mutate(seed: &[u8], rounds: usize, mut f: impl FnMut(&[u8])) {
    let mut next = rng(0x9e3779b97f4a7c15 ^ seed.len() as u64);
    for _ in 0..rounds {
        let mut buf = seed.to_vec();
        for _ in 0..(next() % 8 + 1) {
            if buf.is_empty() {
                break;
            }
            let i = (next() as usize) % buf.len();
            buf[i] = next() as u8;
        }
        f(&buf);
    }
}
#[cfg(test)]
mod tests {
    use super::mutate;
    #[test]
    fn html_parser_survives_mutations() {
        mutate(
            b"<html><body><p class=x>hi &amp; bye</p><a href=/x>l</a></body></html>",
            2000,
            |b| {
                let _ =
                    crate::engine::parse_html(&String::from_utf8_lossy(b), "https://example.com/");
            },
        );
    }
    #[test]
    fn url_parser_survives_mutations() {
        mutate(b"https://user@example.com:443/a/b?x=1#frag", 2000, |b| {
            let _ = crate::url::parse_absolute(&String::from_utf8_lossy(b));
        });
    }
    #[test]
    fn gzip_survives_mutations() {
        mutate(
            &[
                0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 7, 0, 0x86, 0xa6,
                0x10, 0x36, 5, 0, 0, 0,
            ],
            2000,
            |b| {
                let _ = crate::gzip::gunzip(b, 1 << 20);
            },
        );
    }
}
