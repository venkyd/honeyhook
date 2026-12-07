// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! Reads the `id` of a JSON-RPC message as the text it was written in.
//!
//! The JSON parser turns a number too large for 64 bits into a float, so an
//! id read through it cannot always be written back as the client knows it.
//! This module finds the top-level `id` member of a message (or of each
//! message in a batch) without interpreting any value, and hands back its
//! bytes. It also works on a line the JSON parser rejects, as long as the
//! line's brackets and strings are in order, so that the client can be given
//! an error for a response that had to be withheld unread.
//!
//! Nothing here decides whether a line is valid JSON. The relay does that
//! with the JSON parser.

/// The top-level members of one message that the relay needs.
pub struct Item<'a> {
    /// The value of the last `id` member, as written.
    pub id: Option<&'a [u8]>,
    /// Whether there is a `method` member.
    pub has_method: bool,
}

/// One line: a single message, or a batch of them.
pub struct Envelope<'a> {
    /// Whether the line is an array.
    pub batch: bool,
    /// The message, or each item of the batch. An item that is not an object
    /// has no members.
    pub items: Vec<Item<'a>>,
}

/// Reads a line. `None` when its brackets and strings do not add up to one
/// value, or when that value is neither an object nor an array.
pub fn read(body: &[u8]) -> Option<Envelope<'_>> {
    let mut scanner = Scanner { bytes: body, at: 0 };
    scanner.skip_space();
    let envelope = match scanner.peek()? {
        b'{' => Envelope {
            batch: false,
            items: vec![scanner.object()?],
        },
        b'[' => {
            let mut items = Vec::new();
            scanner.at += 1;
            scanner.skip_space();
            if scanner.peek()? == b']' {
                scanner.at += 1;
            } else {
                loop {
                    scanner.skip_space();
                    if scanner.peek()? == b'{' {
                        items.push(scanner.object()?);
                    } else {
                        scanner.value()?;
                        items.push(Item {
                            id: None,
                            has_method: false,
                        });
                    }
                    scanner.skip_space();
                    match scanner.next()? {
                        b',' => {}
                        b']' => break,
                        _ => return None,
                    }
                }
            }
            Envelope { batch: true, items }
        }
        _ => return None,
    };
    scanner.skip_space();
    (scanner.at == body.len()).then_some(envelope)
}

/// Whether `text` is a number as JSON writes one.
pub fn is_number(text: &[u8]) -> bool {
    let digits = |text: &[u8]| text.iter().take_while(|b| b.is_ascii_digit()).count();
    let text = text.strip_prefix(b"-").unwrap_or(text);
    let whole = digits(text);
    if whole == 0 || (whole > 1 && text[0] == b'0') {
        return false;
    }
    let mut rest = &text[whole..];
    if let Some(fraction) = rest.strip_prefix(b".") {
        let count = digits(fraction);
        if count == 0 {
            return false;
        }
        rest = &fraction[count..];
    }
    if let Some(exponent) = rest.strip_prefix(b"e").or_else(|| rest.strip_prefix(b"E")) {
        let exponent = exponent
            .strip_prefix(b"+")
            .or_else(|| exponent.strip_prefix(b"-"))
            .unwrap_or(exponent);
        let count = digits(exponent);
        if count == 0 {
            return false;
        }
        rest = &exponent[count..];
    }
    rest.is_empty()
}

struct Scanner<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Scanner<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        Some(byte)
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    /// A string, from its opening quote to its closing one, quotes included.
    fn string(&mut self) -> Option<&'a [u8]> {
        let start = self.at;
        if self.next()? != b'"' {
            return None;
        }
        loop {
            let rest = &self.bytes[self.at..];
            let stop = rest.iter().position(|&b| b == b'"' || b == b'\\')?;
            self.at += stop + 1;
            if rest[stop] == b'"' {
                return Some(&self.bytes[start..self.at]);
            }
            // A backslash: whatever follows it does not end the string.
            self.next()?;
        }
    }

    /// Any value, as written. What is inside it is not looked at, beyond
    /// finding where it ends.
    fn value(&mut self) -> Option<&'a [u8]> {
        let start = self.at;
        match self.peek()? {
            b'"' => return self.string(),
            b'{' | b'[' => {
                let mut depth = 0usize;
                loop {
                    match self.peek()? {
                        b'"' => {
                            self.string()?;
                            continue;
                        }
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => depth -= 1,
                        _ => {}
                    }
                    self.at += 1;
                    if depth == 0 {
                        break;
                    }
                }
            }
            _ => {
                while !matches!(
                    self.peek(),
                    None | Some(b',' | b'}' | b']' | b'"' | b':' | b' ' | b'\t' | b'\n' | b'\r')
                ) {
                    self.at += 1;
                }
                if self.at == start {
                    return None;
                }
            }
        }
        Some(&self.bytes[start..self.at])
    }

    /// An object, from its opening brace: its `id` and whether it has a `method`.
    fn object(&mut self) -> Option<Item<'a>> {
        let mut item = Item {
            id: None,
            has_method: false,
        };
        self.at += 1;
        self.skip_space();
        if self.peek()? == b'}' {
            self.at += 1;
            return Some(item);
        }
        loop {
            self.skip_space();
            let name = self.string()?;
            self.skip_space();
            if self.next()? != b':' {
                return None;
            }
            self.skip_space();
            let value = self.value()?;
            if is_name(name, "id") {
                // The last of several wins, as it does for a JSON parser.
                item.id = Some(value);
            } else if is_name(name, "method") {
                item.has_method = true;
            }
            self.skip_space();
            match self.next()? {
                b',' => {}
                b'}' => return Some(item),
                _ => return None,
            }
        }
    }
}

/// Whether a member name, as written with its quotes, reads as `name`.
fn is_name(written: &[u8], name: &str) -> bool {
    if written.contains(&b'\\') {
        return serde_json::from_slice::<String>(written).is_ok_and(|read| read == name);
    }
    written.len() == name.len() + 2 && &written[1..=name.len()] == name.as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(line: &str) -> Option<Vec<Option<&str>>> {
        Some(
            read(line.as_bytes())?
                .items
                .iter()
                .map(|item| item.id.map(|id| std::str::from_utf8(id).unwrap()))
                .collect(),
        )
    }

    #[test]
    fn the_id_is_read_as_it_was_written() {
        for (line, id) in [
            (r#"{"jsonrpc":"2.0","id":1,"result":{}}"#, Some("1")),
            (
                r#" { "id" : 123456789012345678901234567890 , "result" : {"id": 2} } "#,
                Some("123456789012345678901234567890"),
            ),
            (
                r#"{"result":{"id":2,"a":[{"id":3}]},"id":"a\"}b"}"#,
                Some(r#""a\"}b""#),
            ),
            (r#"{"id":1,"id":1.50e0}"#, Some("1.50e0")),
            (r#"{"id":{"a":[1,"]"]},"x":null}"#, Some(r#"{"a":[1,"]"]}"#)),
            (r#"{"method":"ping"}"#, None),
            ("{}", None),
            // Unreadable to a JSON parser, but the id is still there.
            (r#"{"id":7,"result":"\ud800","n":1e999}"#, Some("7")),
        ] {
            assert_eq!(ids(line), Some(vec![id]), "{line}");
        }
        assert_eq!(
            ids(r#"[{"id":1},{"method":"m"},3,"x",{"id":"b"}]"#),
            Some(vec![Some("1"), None, None, None, Some("\"b\"")])
        );
        assert_eq!(ids("[]"), Some(vec![]));
        let envelope = read(br#"[{"id":1,"method":"m"}]"#).unwrap();
        assert!(envelope.batch && envelope.items[0].has_method);
        assert!(!read(br#"{"id":1}"#).unwrap().batch);
    }

    #[test]
    fn a_line_that_does_not_hold_together_has_no_id() {
        for line in [
            "",
            "plain text",
            "3",
            r#""id""#,
            r#"{"id":1"#,
            r#"{"id":1,"result":{"text":"cut off"#,
            r#"{"id":1} trailing"#,
            r#"{"id":1}{"id":2}"#,
            r#"{"id" 1}"#,
            r#"{"id":}"#,
            r#"{id:1}"#,
            r#"[{"id":1},"#,
            r#"{"id":1,"a":"\"#,
        ] {
            assert!(read(line.as_bytes()).is_none(), "{line}");
        }
        // Deep nesting does not use the stack.
        let deep = format!(
            r#"{{"id":5,"deep":{}{}}}"#,
            "[".repeat(100_000),
            "]".repeat(100_000)
        );
        assert_eq!(ids(&deep), Some(vec![Some("5")]));
    }

    #[test]
    fn numbers_are_told_from_other_text() {
        for good in [
            "0", "-0", "7", "-12", "1.5", "1e9", "1E+9", "1.50e-03", "1e999",
        ] {
            assert!(is_number(good.as_bytes()), "{good}");
        }
        for bad in [
            "", "-", "01", "1.", ".5", "1e", "1e+", "+1", "1 ", "0x1", "true", "1,2", "NaN",
        ] {
            assert!(!is_number(bad.as_bytes()), "{bad}");
        }
    }
}
