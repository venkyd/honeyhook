//! The decoders behind the matcher's decoding passes.
//!
//! There are two kinds:
//!
//! - Normalisers rewrite a whole text and leave most of it unchanged:
//!   [`json_unescape`] and [`percent_decode`]. Each returns `None` when it has
//!   nothing to decode, so an untouched text costs no copy.
//! - Extractors find runs that look encoded and turn each into bytes:
//!   [`next_base64_run`] and [`next_hex_run`], with [`decode_sextets`] and
//!   [`decode_nibbles`].
//!
//! None of these fail. Input that is not validly encoded is passed through or
//! decoded to bytes that match nothing.

use memchr::memchr;

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Four hex digits as a number.
fn hex4(digits: &[u8]) -> Option<u32> {
    if digits.len() < 4 {
        return None;
    }
    digits[..4]
        .iter()
        .try_fold(0u32, |acc, &d| Some((acc << 4) | u32::from(hex_value(d)?)))
}

/// A `\uXXXX` escape (or a surrogate pair of them) at the start of `input`:
/// the character and how many bytes the escape takes.
fn unicode_escape(input: &[u8]) -> Option<(char, usize)> {
    let unit = |at: usize| -> Option<u32> {
        let escape = input.get(at..at + 6)?;
        if &escape[..2] == b"\\u" {
            hex4(&escape[2..])
        } else {
            None
        }
    };
    let first = unit(0)?;
    if (0xD800..0xDC00).contains(&first) {
        let second = unit(6)?;
        if !(0xDC00..0xE000).contains(&second) {
            return None;
        }
        let scalar = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
        return Some((char::from_u32(scalar)?, 12));
    }
    Some((char::from_u32(first)?, 6))
}

/// Undoes one level of JSON string escaping across a whole text.
///
/// Escapes are decoded wherever they appear, without parsing the JSON around
/// them. A backslash that does not start a valid escape is kept as it is.
/// Returns `None` if nothing was decoded.
pub(crate) fn json_unescape(input: &[u8]) -> Option<Vec<u8>> {
    let mut at = memchr(b'\\', input)?;
    let mut out = Vec::with_capacity(input.len());
    out.extend_from_slice(&input[..at]);
    let mut changed = false;
    loop {
        // `input[at]` is a backslash.
        let simple = match input.get(at + 1) {
            Some(b'"') => Some(b'"'),
            Some(b'\\') => Some(b'\\'),
            Some(b'/') => Some(b'/'),
            Some(b'b') => Some(0x08),
            Some(b'f') => Some(0x0C),
            Some(b'n') => Some(b'\n'),
            Some(b'r') => Some(b'\r'),
            Some(b't') => Some(b'\t'),
            _ => None,
        };
        if let Some(byte) = simple {
            out.push(byte);
            at += 2;
            changed = true;
        } else if let Some((character, used)) = unicode_escape(&input[at..]) {
            out.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
            at += used;
            changed = true;
        } else {
            out.push(b'\\');
            at += 1;
        }
        match memchr(b'\\', &input[at..]) {
            Some(next) => {
                out.extend_from_slice(&input[at..at + next]);
                at += next;
            }
            None => {
                out.extend_from_slice(&input[at..]);
                break;
            }
        }
    }
    changed.then_some(out)
}

/// Undoes one level of percent-encoding across a whole text: every `%XX` with
/// two hex digits becomes that byte. Returns `None` if nothing was decoded.
pub(crate) fn percent_decode(input: &[u8]) -> Option<Vec<u8>> {
    let escape_at = |from: usize| -> Option<(usize, u8)> {
        let mut search = from;
        loop {
            let at = search + memchr(b'%', &input[search..])?;
            if let (Some(&high), Some(&low)) = (input.get(at + 1), input.get(at + 2)) {
                if let (Some(high), Some(low)) = (hex_value(high), hex_value(low)) {
                    return Some((at, (high << 4) | low));
                }
            }
            search = at + 1;
        }
    };
    let (mut at, mut byte) = escape_at(0)?;
    let mut out = Vec::with_capacity(input.len());
    let mut copied = 0;
    loop {
        out.extend_from_slice(&input[copied..at]);
        out.push(byte);
        copied = at + 3;
        match escape_at(copied) {
            Some(next) => (at, byte) = next,
            None => break,
        }
    }
    out.extend_from_slice(&input[copied..]);
    Some(out)
}

const OTHER: u8 = 0xFF;
const SKIP: u8 = 0xFE;

/// Byte to base64 value, for the standard and the URL-safe alphabet at once.
/// Line breaks are [`SKIP`] so wrapped base64 reads as one run; everything
/// else, padding included, is [`OTHER`] and ends a run.
const BASE64: [u8; 256] = {
    let mut table = [OTHER; 256];
    let mut i = 0u8;
    while i < 26 {
        table[(b'A' + i) as usize] = i;
        table[(b'a' + i) as usize] = 26 + i;
        i += 1;
    }
    let mut i = 0u8;
    while i < 10 {
        table[(b'0' + i) as usize] = 52 + i;
        i += 1;
    }
    table[b'+' as usize] = 62;
    table[b'-' as usize] = 62;
    table[b'/' as usize] = 63;
    table[b'_' as usize] = 63;
    table[b'\n' as usize] = SKIP;
    table[b'\r' as usize] = SKIP;
    table
};

/// Byte to hex value. Spaces, line breaks and colons between digits are
/// [`SKIP`], which covers `xxd -p` output, spaced byte lists and
/// colon-separated fingerprints.
const HEX: [u8; 256] = {
    let mut table = [OTHER; 256];
    let mut i = 0u8;
    while i < 10 {
        table[(b'0' + i) as usize] = i;
        i += 1;
    }
    let mut i = 0u8;
    while i < 6 {
        table[(b'a' + i) as usize] = 10 + i;
        table[(b'A' + i) as usize] = 10 + i;
        i += 1;
    }
    table[b' ' as usize] = SKIP;
    table[b'\n' as usize] = SKIP;
    table[b'\r' as usize] = SKIP;
    table[b':' as usize] = SKIP;
    table
};

/// Finds the next run of at least `min_digits` digits at or after `*pos`,
/// leaves the digit values in `digits`, and moves `*pos` past the run.
/// Returns `false` when the input is exhausted.
fn next_run(
    table: &[u8; 256],
    input: &[u8],
    pos: &mut usize,
    min_digits: usize,
    digits: &mut Vec<u8>,
) -> bool {
    loop {
        digits.clear();
        while *pos < input.len() && table[input[*pos] as usize] >= SKIP {
            *pos += 1;
        }
        if *pos >= input.len() {
            return false;
        }
        while *pos < input.len() {
            let value = table[input[*pos] as usize];
            if value == OTHER {
                break;
            }
            if value != SKIP {
                digits.push(value);
            }
            *pos += 1;
        }
        if digits.len() >= min_digits {
            return true;
        }
    }
}

/// The next base64 run: its 6-bit values, with line breaks inside it dropped.
pub(crate) fn next_base64_run(
    input: &[u8],
    pos: &mut usize,
    min_sextets: usize,
    sextets: &mut Vec<u8>,
) -> bool {
    next_run(&BASE64, input, pos, min_sextets, sextets)
}

/// The next hex run: its 4-bit values, with separators inside it dropped.
pub(crate) fn next_hex_run(
    input: &[u8],
    pos: &mut usize,
    min_nibbles: usize,
    nibbles: &mut Vec<u8>,
) -> bool {
    next_run(&HEX, input, pos, min_nibbles, nibbles)
}

/// How many bytes [`decode_sextets`] produces from this many 6-bit values.
pub(crate) fn sextets_decoded_len(sextets: usize) -> usize {
    sextets * 6 / 8
}

/// Packs 6-bit values into bytes, replacing the contents of `out`.
/// Left-over bits at the end are dropped, as a base64 decoder does.
pub(crate) fn decode_sextets(sextets: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(sextets_decoded_len(sextets.len()));
    let mut groups = sextets.chunks_exact(4);
    for group in &mut groups {
        let bits = (u32::from(group[0]) << 18)
            | (u32::from(group[1]) << 12)
            | (u32::from(group[2]) << 6)
            | u32::from(group[3]);
        out.extend_from_slice(&[(bits >> 16) as u8, (bits >> 8) as u8, bits as u8]);
    }
    match *groups.remainder() {
        [a, b] => out.push((a << 2) | (b >> 4)),
        [a, b, c] => out.extend_from_slice(&[(a << 2) | (b >> 4), (b << 4) | (c >> 2)]),
        _ => {}
    }
}

/// Packs 4-bit values into bytes, replacing the contents of `out`.
/// A left-over value at the end is dropped.
pub(crate) fn decode_nibbles(nibbles: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.extend(nibbles.chunks_exact(2).map(|pair| (pair[0] << 4) | pair[1]));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unescaped(input: &str) -> Option<String> {
        json_unescape(input.as_bytes()).map(|bytes| String::from_utf8(bytes).unwrap())
    }

    #[test]
    fn json_unescape_decodes_every_kind_of_escape() {
        assert_eq!(
            unescaped(r#"a\"b\\c\/d\be\ff\ng\rh\ti"#).unwrap(),
            "a\"b\\c/d\u{8}e\u{c}f\ng\rh\ti"
        );
        assert_eq!(unescaped(r"k\u003dv\u0027").unwrap(), "k=v'");
        assert_eq!(unescaped(r"caf\u00e9 \ud83d\ude00").unwrap(), "café 😀");
        assert_eq!(unescaped(r"\u003D").unwrap(), "=");
    }

    #[test]
    fn json_unescape_returns_none_when_nothing_changes() {
        assert_eq!(unescaped("no escapes here"), None);
        assert_eq!(unescaped(""), None);
        assert_eq!(unescaped(r"\x \q \u12 \u12g4 \ud83d alone \"), None);
    }

    #[test]
    fn json_unescape_keeps_what_it_cannot_decode() {
        assert_eq!(unescaped(r"\x41\n").unwrap(), "\\x41\n");
        assert_eq!(unescaped(r"\ud83d\n").unwrap(), "\\ud83d\n");
        assert_eq!(unescaped(r"\ud83d\u0041").unwrap(), "\\ud83dA");
        assert_eq!(unescaped(r"tail\n\").unwrap(), "tail\n\\");
    }

    #[test]
    fn json_unescape_peels_one_level_at_a_time() {
        let twice = r"k\\u003dv";
        let once = unescaped(twice).unwrap();
        assert_eq!(once, r"k\u003dv");
        assert_eq!(unescaped(&once).unwrap(), "k=v");
    }

    fn percent_decoded(input: &str) -> Option<Vec<u8>> {
        percent_decode(input.as_bytes())
    }

    #[test]
    fn percent_decode_decodes_escapes() {
        assert_eq!(percent_decoded("a%3Db%2bc").unwrap(), b"a=b+c");
        assert_eq!(percent_decoded("%41").unwrap(), b"A");
        assert_eq!(percent_decoded("%ff%00").unwrap(), [0xFF, 0x00]);
        assert_eq!(percent_decoded("%2541").unwrap(), b"%41");
    }

    #[test]
    fn percent_decode_leaves_other_percent_signs() {
        assert_eq!(percent_decoded("100% sure, 5%, %zz, %4"), None);
        assert_eq!(percent_decoded("50%% %41 %").unwrap(), b"50%% A %");
        assert_eq!(percent_decoded(""), None);
    }

    fn base64_runs(input: &[u8], min: usize) -> Vec<Vec<u8>> {
        let (mut pos, mut sextets, mut out, mut runs) = (0, Vec::new(), Vec::new(), Vec::new());
        while next_base64_run(input, &mut pos, min, &mut sextets) {
            decode_sextets(&sextets, &mut out);
            runs.push(out.clone());
        }
        runs
    }

    #[test]
    fn base64_decodes_both_alphabets_and_every_padding() {
        assert_eq!(base64_runs(b"aGVsbG8gd29ybGQ=", 4), [b"hello world"]);
        assert_eq!(base64_runs(b"aGVsbG8gd29ybGQh", 4), [b"hello world!"]);
        assert_eq!(base64_runs(b"aGVsbG8gd29ybA==", 4), [b"hello worl"]);
        assert_eq!(base64_runs(b"+/+/", 4), [[0xFB, 0xFF, 0xBF]]);
        assert_eq!(base64_runs(b"-_-_", 4), [[0xFB, 0xFF, 0xBF]]);
    }

    #[test]
    fn base64_reads_wrapped_lines_as_one_run() {
        assert_eq!(base64_runs(b"aGVsbG8g\r\nd29ybGQh", 4), [b"hello world!"]);
    }

    #[test]
    fn base64_splits_runs_and_drops_short_ones() {
        let runs = base64_runs(b"aGVsbG8gd29ybGQh, abc; aGVsbG8gd29ybGQh", 8);
        assert_eq!(runs, [b"hello world!", b"hello world!"]);
        assert!(base64_runs(b"", 4).is_empty());
        assert!(base64_runs(b"== \n\n ==", 1).is_empty());
    }

    fn hex_runs(input: &[u8], min: usize) -> Vec<Vec<u8>> {
        let (mut pos, mut nibbles, mut out, mut runs) = (0, Vec::new(), Vec::new(), Vec::new());
        while next_hex_run(input, &mut pos, min, &mut nibbles) {
            decode_nibbles(&nibbles, &mut out);
            runs.push(out.clone());
        }
        runs
    }

    #[test]
    fn hex_decodes_plain_spaced_and_wrapped_digits() {
        assert_eq!(hex_runs(b"68656c6c6f", 4), [b"hello"]);
        assert_eq!(hex_runs(b"68656C6C6F", 4), [b"hello"]);
        assert_eq!(hex_runs(b"68 65 6c 6c 6f", 4), [b"hello"]);
        assert_eq!(hex_runs(b"68:65:6c:6c:6f", 4), [b"hello"]);
        assert_eq!(hex_runs(b"6865\n6c6c\n6f", 4), [b"hello"]);
    }

    #[test]
    fn hex_splits_runs_and_drops_short_ones() {
        assert_eq!(hex_runs(b"key=68656c6c6f;", 4), [b"hello"]);
        assert_eq!(hex_runs(b"x 6865 x 6c6c6f6f x", 6), [b"lloo"]);
        assert!(hex_runs(b"   : \n ", 1).is_empty());
    }

    #[test]
    fn decoded_length_matches_the_decoder() {
        let mut out = Vec::new();
        for len in 0..40 {
            decode_sextets(&vec![1; len], &mut out);
            assert_eq!(out.len(), sextets_decoded_len(len), "{len} sextets");
        }
    }
}
