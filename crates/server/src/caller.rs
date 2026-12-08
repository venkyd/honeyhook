// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! What an inference hook request says about who and what sent it, for the
//! alert: the account, the application, the session, the model and the
//! request's `metadata`, which becomes labels.
//!
//! The body is read here only when an alert is being written, and after the
//! verdict has been sent. A request that is allowed never comes this way.
//!
//! The body can be 64 MiB, and nearly all of that is `messages`. So it is not
//! parsed into a tree: one pass walks the top-level object and steps over
//! every value without decoding it. The five members wanted are taken as the
//! text they have in the body, and only a short JSON string among them is
//! decoded. The pass stops as soon as all five have been seen.
//!
//! Nothing here fails a request, and one bad member does not lose another:
//!
//! - A body that is not a JSON object gives nothing.
//! - A member that is missing, null, or of another type than the one wanted
//!   gives no value. So does a string that cannot be decoded (one with half
//!   of a surrogate pair, say), and a number no parser could hold.
//! - A string longer than an alert carries is never decoded or copied.
//! - A body that stops being JSON part of the way gives what was read before
//!   that. Bytes that are not UTF-8 inside one of the five members count as
//!   that: the pass ends there.
//! - When a member is there twice, the first is the one taken, whether or
//!   not it gave a value.
//!
//! What is left that a request can make this cost: a member name written
//! with escapes is decoded by the parser before it can be compared, so a
//! very long escaped name is copied once.
//!
//! The values are returned as the request gave them. The caller screens them
//! for tokens before any goes into an alert.

use std::fmt;

use honeyhook_core::alert::CONTEXT_VALUE_MAX_BYTES;
use honeyhook_core::alert::label_key_fits;
use serde::de::DeserializeSeed;
use serde::de::Deserializer;
use serde::de::Error;
use serde::de::IgnoredAny;
use serde::de::MapAccess;
use serde::de::Visitor;
use serde_json::value::RawValue;

/// What the request said about its caller. Unscreened.
#[derive(Default, PartialEq, Eq)]
pub struct Caller {
    /// `actor.id`: the account.
    pub actor_id: Option<String>,
    /// `source.application`: the application, such as `claude-code`.
    pub source_application: Option<String>,
    /// `session_id`.
    pub session_id: Option<String>,
    /// `model`.
    pub model: Option<String>,
    /// `metadata`: its members that have a label's key and a short string
    /// value, in the order they are written, from among the first
    /// [`METADATA_MEMBERS_READ`]. Only the first member of each name is
    /// looked at.
    pub metadata: Vec<(String, String)>,
}

/// Only this many members of `metadata` are looked at, so that a request
/// cannot make an alert expensive. An alert carries at most 16 labels.
pub const METADATA_MEMBERS_READ: usize = honeyhook_core::alert::MAX_LABELS_OFFERED;

/// The longest a JSON string of [`CONTEXT_VALUE_MAX_BYTES`] bytes can be as
/// it is written: every byte as a `\uXXXX` escape, and the two quotes.
const TEXT_MAX_WRITTEN: usize = CONTEXT_VALUE_MAX_BYTES * 6 + 2;

/// Says which members were found, not what they hold: they are unscreened.
impl fmt::Debug for Caller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Caller")
            .field("actor_id", &self.actor_id.is_some())
            .field("source_application", &self.source_application.is_some())
            .field("session_id", &self.session_id.is_some())
            .field("model", &self.model.is_some())
            .field("metadata", &self.metadata.len())
            .finish()
    }
}

impl Caller {
    /// Reads the caller out of a hook request body.
    pub fn of(body: &[u8]) -> Caller {
        let mut caller = Caller::default();
        let mut json = serde_json::Deserializer::from_slice(body);
        // An error means the body is not a JSON object, stopped being JSON,
        // or the pass ended early because it had all it wanted. What was
        // read until then stands in every case.
        let _ = json.deserialize_map(Envelope(&mut caller));
        caller
    }
}

/// The error that ends a pass early, on purpose.
fn done<E: Error>() -> E {
    E::custom("done")
}

/// The top-level object of the request.
struct Envelope<'c>(&'c mut Caller);

impl<'de> Visitor<'de> for Envelope<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let caller = self.0;
        // Which of the five have gone by, with or without a usable value.
        let mut seen = [false; 5];
        while let Some(key) = map.next_key_seed(OneOf(&WANTED))? {
            // The first of a repeated member is the one taken.
            let Some(which) = key.filter(|which| !seen[*which]) else {
                map.next_value::<IgnoredAny>()?;
                continue;
            };
            seen[which] = true;
            // The value as it is written, stepped over and not decoded.
            let written = map.next_value::<&RawValue>()?.get();
            match WANTED[which] {
                "actor" => caller.actor_id = member(written, "id"),
                "source" => caller.source_application = member(written, "application"),
                "session_id" => caller.session_id = text(written),
                "model" => caller.model = text(written),
                _ => metadata(written, &mut caller.metadata),
            }
            if seen == [true; 5] {
                // Nothing further is wanted: the rest of the body, which may
                // be most of it, is not read.
                return Err(done());
            }
        }
        Ok(())
    }
}

/// The top-level members wanted.
const WANTED: [&str; 5] = ["actor", "source", "session_id", "model", "metadata"];

/// A member name, as its place in `.0` if it is one of those. Compared as
/// the parser hands it over, without a copy.
struct OneOf<'n>(&'n [&'n str]);

impl<'de> DeserializeSeed<'de> for OneOf<'_> {
    type Value = Option<usize>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for OneOf<'_> {
    type Value = Option<usize>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a member name")
    }

    fn visit_str<E: Error>(self, name: &str) -> Result<Self::Value, E> {
        Ok(self.0.iter().position(|wanted| *wanted == name))
    }
}

/// The text of `written`, a JSON value as it stands in the body, if it is a
/// string that an alert could carry. A string too long for that is not
/// decoded.
fn text(written: &str) -> Option<String> {
    if !written.starts_with('"') || written.len() > TEXT_MAX_WRITTEN {
        return None;
    }
    // Fails on a string no text can stand for, such as half a surrogate pair.
    let text: String = serde_json::from_str(written).ok()?;
    (text.len() <= CONTEXT_VALUE_MAX_BYTES).then_some(text)
}

/// The string member `name` of `written`, if that is an object and has one.
/// The first of a repeated member is the one taken.
fn member(written: &str, name: &'static str) -> Option<String> {
    struct Object(&'static str, Option<String>);
    impl<'de> Visitor<'de> for &mut Object {
        type Value = ();

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            while let Some(key) = map.next_key_seed(OneOf(&[self.0]))? {
                if key.is_some() {
                    self.1 = text(map.next_value::<&RawValue>()?.get());
                    return Err(done());
                }
                map.next_value::<IgnoredAny>()?;
            }
            Ok(())
        }
    }
    if !written.starts_with('{') {
        return None;
    }
    let mut object = Object(name, None);
    let _ = serde_json::Deserializer::from_str(written).deserialize_map(&mut object);
    object.1
}

/// Adds to `labels` the members of `written`, if that is an object, that
/// can be labels: see [`Caller::metadata`].
fn metadata(written: &str, labels: &mut Vec<(String, String)>) {
    struct Object<'c>(&'c mut Vec<(String, String)>);
    impl<'de> Visitor<'de> for Object<'_> {
        type Value = ();

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            // The names that have gone by, kept as labels or not.
            let mut names: Vec<String> = Vec::new();
            for _ in 0..METADATA_MEMBERS_READ {
                let Some(name) = map.next_key_seed(LabelKey)? else {
                    return Ok(());
                };
                let written = map.next_value::<&RawValue>()?.get();
                let Some(name) = name.filter(|name| !names.contains(name)) else {
                    continue;
                };
                // A value that is not a string, or is too long, gives no
                // label, and a later member of the same name gives none.
                if let Some(value) = text(written) {
                    self.0.push((name.clone(), value));
                }
                names.push(name);
            }
            // The rest is not looked at.
            Err(done())
        }
    }
    if written.starts_with('{') {
        let _ = serde_json::Deserializer::from_str(written).deserialize_map(Object(labels));
    }
}

/// A member name, copied if it has the form of a label key and so is short.
struct LabelKey;

impl<'de> DeserializeSeed<'de> for LabelKey {
    type Value = Option<String>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for LabelKey {
    type Value = Option<String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a member name")
    }

    fn visit_str<E: Error>(self, name: &str) -> Result<Self::Value, E> {
        Ok(label_key_fits(name).then(|| name.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    fn caller(body: &str) -> Caller {
        Caller::of(body.as_bytes())
    }

    fn full() -> Caller {
        Caller {
            actor_id: Some("user_made_up_01".into()),
            source_application: Some("claude-code".into()),
            session_id: Some("session-41".into()),
            model: Some("example-model".into()),
            metadata: Vec::new(),
        }
    }

    const FRAME: &str = r#"{"type":"prompt","request_id":"msg_made_up_0001","tenant_id":null,
        "actor":{"type":"user","id":"user_made_up_01"},
        "source":{"application":"claude-code"},"session_id":"session-41",
        "model":"example-model","metadata":{},
        "messages":[{"role":"user","content":[{"type":"text","text":"Deploy it. {\"model\":\"no\"}"}]}]}"#;

    #[test]
    fn the_members_are_read_and_nothing_else() {
        assert_eq!(caller(FRAME), full());
        // The members after `messages`, in another order.
        let late = r#"{"messages":[{"role":"user","content":"hello ] } \" \\","deep":[[{"model":"inner"}]]}],
            "model":"example-model","session_id":"session-41",
            "source":{"note":[1,2],"application":"claude-code"},
            "actor":{"id":"user_made_up_01","type":"user"}}"#;
        assert_eq!(caller(late), full());
    }

    #[test]
    fn missing_null_and_wrong_typed_members_are_absent() {
        assert_eq!(caller(r#"{"messages":[]}"#), Caller::default());
        assert_eq!(
            caller(
                r#"{"actor":{"type":"user","id":null},"source":{},"session_id":null,"model":null}"#
            ),
            Caller::default()
        );
        assert_eq!(
            caller(
                r#"{"actor":"a","source":["claude-code"],"session_id":41,"model":{"name":"m"},"x":1}"#
            ),
            Caller::default()
        );
        assert_eq!(
            caller(
                r#"{"actor":{"id":{"n":1}},"source":{"application":true},"session_id":[1],"model":1.5}"#
            ),
            Caller::default()
        );
        // One wrong member does not lose the others.
        assert_eq!(
            caller(r#"{"actor":7,"source":null,"session_id":"session-41","model":false}"#),
            Caller {
                session_id: Some("session-41".into()),
                ..Caller::default()
            }
        );
        // A file frame has no model.
        let file = r#"{"type":"file","actor":{"id":"user_made_up_01"},"source":{"application":"claude-code"},"session_id":"session-41"}"#;
        assert_eq!(
            caller(file),
            Caller {
                model: None,
                ..full()
            }
        );
    }

    #[test]
    fn metadata_gives_labels_from_its_string_members() {
        let pair = |key: &str, value: &str| (key.to_owned(), value.to_owned());
        let body = r#"{"metadata":{"team":"payments","Bad Key":"v","count":7,"nested":{"a":"b"},
            "list":["a"],"none":null,"env":"prod","team":"again","empty":""},"model":"example-model"}"#;
        let read = caller(body);
        // Kept in the order written, the first of each name only; the alert
        // sorts them and drops an empty value.
        assert_eq!(
            read.metadata,
            [
                pair("team", "payments"),
                pair("env", "prod"),
                pair("empty", "")
            ]
        );
        assert_eq!(read.model.as_deref(), Some("example-model"));
        // A first member that gives no label still uses the name up.
        let read = caller(r#"{"metadata":{"team":7,"team":"payments","env":"prod"}}"#);
        assert_eq!(read.metadata, [pair("env", "prod")]);
        for other in [
            r#""metadata":{}"#,
            r#""metadata":null"#,
            r#""metadata":"env=prod""#,
            r#""metadata":[{"env":"prod"}]"#,
            r#""metadata":4"#,
        ] {
            let read = caller(&format!(r#"{{{other},"model":"example-model"}}"#));
            assert!(read.metadata.is_empty(), "{other}");
            assert_eq!(read.model.as_deref(), Some("example-model"), "{other}");
        }
        // Only the first members are looked at, however many there are.
        let many: Vec<String> = (0..1000).map(|n| format!(r#""k{n:04}":"v""#)).collect();
        let read = caller(&format!(
            r#"{{"metadata":{{{}}},"model":"example-model"}}"#,
            many.join(",")
        ));
        assert_eq!(read.metadata.len(), METADATA_MEMBERS_READ);
        assert_eq!(read.metadata[63], pair("k0063", "v"));
        assert_eq!(read.model.as_deref(), Some("example-model"));
        // A body that breaks off inside `metadata` gives no labels, and
        // keeps what came before `metadata`.
        let read = caller(r#"{"model":"example-model","metadata":{"env":"prod","team":"pay"#);
        assert!(read.metadata.is_empty());
        assert_eq!(read.model.as_deref(), Some("example-model"));
    }

    #[test]
    fn a_bad_value_in_one_member_does_not_lose_another() {
        let pair = |key: &str, value: &str| (key.to_owned(), value.to_owned());
        // A number no parser could hold.
        let read = caller(r#"{"session_id":1e999,"model":"m"}"#);
        assert_eq!(read.session_id, None);
        assert_eq!(read.model.as_deref(), Some("m"));
        let read = caller(r#"{"metadata":{"a":1e999,"b":"v"},"model":"m"}"#);
        assert_eq!(read.metadata, [pair("b", "v")]);
        assert_eq!(read.model.as_deref(), Some("m"));
        let read = caller(r#"{"actor":{"note":1e999,"id":"user_made_up_01"},"model":"m"}"#);
        assert_eq!(read.actor_id.as_deref(), Some("user_made_up_01"));
        assert_eq!(read.model.as_deref(), Some("m"));
        let read = caller(r#"{"actor":{"id":1e999},"source":{"application":-1e999},"model":"m"}"#);
        assert_eq!((read.actor_id, read.source_application), (None, None));
        assert_eq!(read.model.as_deref(), Some("m"));
        // Half of a surrogate pair: that value is lost, and no other.
        let read = caller(r#"{"metadata":{"a":"\ud800","b":"v"},"model":"m"}"#);
        assert_eq!(read.metadata, [pair("b", "v")]);
        assert_eq!(read.model.as_deref(), Some("m"));
        let read = caller(r#"{"session_id":"x\ud800","actor":{"id":"\udc00"},"model":"m"}"#);
        assert_eq!((read.session_id, read.actor_id), (None, None));
        assert_eq!(read.model.as_deref(), Some("m"));
        // The same things under names that are not wanted.
        let read = caller(r#"{"x":1e999,"y":"\ud800","model":"m"}"#);
        assert_eq!(read.model.as_deref(), Some("m"));
    }

    #[test]
    fn a_long_escaped_value_is_not_decoded() {
        // Every character written as an escape: six times as long as it reads.
        let fits = "\\u0061".repeat(CONTEXT_VALUE_MAX_BYTES);
        let long = "\\u0061".repeat(CONTEXT_VALUE_MAX_BYTES + 1);
        let body = format!(
            r#"{{"session_id":"{fits}","model":"{long}","metadata":{{"a":"{long}","b":"{fits}"}}}}"#
        );
        let read = caller(&body);
        assert_eq!(read.session_id, Some("a".repeat(CONTEXT_VALUE_MAX_BYTES)));
        assert_eq!(read.model, None);
        assert_eq!(read.metadata.len(), 1);
        assert_eq!(read.metadata[0].0, "b");
        // Short as written, long as read: four bytes from six.
        let wide = "\\u20ac".repeat(86);
        let read = caller(&format!(r#"{{"model":"{wide}"}}"#));
        assert_eq!(read.model, None);
    }

    #[test]
    fn bytes_that_are_not_utf8_in_a_wanted_member_end_the_pass() {
        let mut body = br#"{"session_id":"session-41","model":"m"#.to_vec();
        body.extend([0xff, b'"', b',']);
        body.extend(br#""actor":{"id":"user_made_up_01"}}"#);
        let read = Caller::of(&body);
        assert_eq!(read.session_id.as_deref(), Some("session-41"));
        assert_eq!((read.model, read.actor_id), (None, None));
    }

    #[test]
    fn a_body_that_is_not_a_json_object_gives_nothing() {
        for body in [
            "",
            "not json",
            "[]",
            r#"["actor"]"#,
            "\"model\"",
            "41",
            "null",
        ] {
            assert_eq!(caller(body), Caller::default(), "{body}");
        }
        assert_eq!(Caller::of(&[0xff, 0xfe, b'{']), Caller::default());
    }

    #[test]
    fn a_body_that_breaks_off_gives_what_came_before() {
        let cut = r#"{"session_id":"session-41","model":"example-model","messages":[{"role":"us"#;
        assert_eq!(
            caller(cut),
            Caller {
                session_id: Some("session-41".into()),
                model: Some("example-model".into()),
                ..Caller::default()
            }
        );
    }

    #[test]
    fn deep_nesting_is_stepped_over() {
        // Values that are not wanted are skipped without recursion, so no
        // depth of nesting overflows the stack or stops the pass.
        let deep = format!(
            r#"{{"model":"example-model","messages":{}{},"session_id":"session-41"}}"#,
            "[".repeat(200_000),
            "]".repeat(200_000)
        );
        assert_eq!(
            caller(&deep),
            Caller {
                session_id: Some("session-41".into()),
                model: Some("example-model".into()),
                ..Caller::default()
            }
        );
        // The same inside a member that is wanted.
        let deep = format!(
            r#"{{"actor":{{"note":{0}{1},"id":"user_made_up_01"}},"model":{0}{1},"metadata":{{"a":{0}{1},"env":"prod"}}}}"#,
            "[".repeat(200_000),
            "]".repeat(200_000)
        );
        let read = caller(&deep);
        assert_eq!(read.actor_id.as_deref(), Some("user_made_up_01"));
        assert_eq!(read.model, None);
        assert_eq!(read.metadata, [("env".to_owned(), "prod".to_owned())]);
    }

    #[test]
    fn the_first_of_a_repeated_member_is_taken() {
        let twice = r#"{"model":"first","model":"second","actor":{"id":"one","id":"two"},"actor":{"id":"three"}}"#;
        assert_eq!(
            caller(twice),
            Caller {
                actor_id: Some("one".into()),
                model: Some("first".into()),
                ..Caller::default()
            }
        );
        // A first that is null is still the first.
        assert_eq!(
            caller(r#"{"model":null,"model":"second"}"#),
            Caller::default()
        );
    }

    #[test]
    fn escapes_are_undone_and_long_values_are_not_kept() {
        let escaped = r#"{"session_id":"caf\u00e9 \"7\"","model":"a\nb"}"#;
        assert_eq!(
            caller(escaped),
            Caller {
                session_id: Some("caf\u{e9} \"7\"".into()),
                // Kept here; the alert leaves out a value with a control character.
                model: Some("a\nb".into()),
                ..Caller::default()
            }
        );
        let fits = "a".repeat(CONTEXT_VALUE_MAX_BYTES);
        let long = "a".repeat(CONTEXT_VALUE_MAX_BYTES + 1);
        let body = format!(r#"{{"session_id":"{fits}","model":"{long}"}}"#);
        assert_eq!(
            caller(&body),
            Caller {
                session_id: Some(fits),
                ..Caller::default()
            }
        );
    }

    /// A body of about `size` bytes, nearly all of it `messages`, with the
    /// caller's members before them or after.
    fn large(size: usize, members_first: bool) -> String {
        let members = r#""metadata":{},"actor":{"type":"user","id":"user_made_up_01"},"source":{"application":"claude-code"},"session_id":"session-41","model":"example-model""#;
        let message = r#"{"role":"user","content":[{"type":"text","text":"A line of a transcript with a \"quoted\" word, a path C:\\work\\notes.txt and a line break.\n"}]},"#;
        let mut messages = String::with_capacity(size + message.len());
        while messages.len() < size {
            messages.push_str(message);
        }
        messages.pop();
        if members_first {
            format!(r#"{{"type":"prompt",{members},"messages":[{messages}]}}"#)
        } else {
            format!(r#"{{"type":"prompt","messages":[{messages}],{members}}}"#)
        }
    }

    #[test]
    fn a_large_body_is_read_whichever_end_the_members_are_at() {
        for members_first in [true, false] {
            assert_eq!(Caller::of(large(1 << 20, members_first).as_bytes()), full());
        }
    }

    /// Prints how long the reading takes on a 32 MiB body, and in the worst
    /// cases at 64 MiB:
    ///
    ///     cargo test --release -p honeyhook-server -- --ignored --nocapture timing
    #[test]
    #[ignore = "a measurement, not a check"]
    fn timing_on_a_32_mib_body() {
        for (members_first, label) in [(true, "before"), (false, "after")] {
            let body = large(32 << 20, members_first);
            let mut times = Vec::new();
            for _ in 0..7 {
                let started = Instant::now();
                let read = Caller::of(body.as_bytes());
                times.push(started.elapsed());
                assert_eq!(read, full());
            }
            times.sort();
            println!(
                "{} MiB, members {label} messages: median {:?}, slowest {:?}",
                body.len() >> 20,
                times[times.len() / 2],
                times[times.len() - 1]
            );
        }
        // One 32 MiB string, the cheapest thing to step over.
        let body = format!(
            r#"{{"messages":"{}","model":"example-model"}}"#,
            "a".repeat(32 << 20)
        );
        let started = Instant::now();
        let read = Caller::of(body.as_bytes());
        println!("32 MiB in one string: {:?}", started.elapsed());
        assert_eq!(read.model.as_deref(), Some("example-model"));
        // The worst a request can do, at the 64 MiB the server accepts.
        let size = 64 << 20;
        let members = |count: usize| {
            let all: Vec<String> = (0..count).map(|n| format!(r#""{n}":1"#)).collect();
            all.join(",")
        };
        let escaped = "\\u0061".repeat(size / 6);
        let cases = [
            (
                "metadata with 8M members",
                format!(r#"{{"metadata":{{{}}}}}"#, members(size / 11)),
            ),
            (
                "actor with 8M members and no id",
                format!(r#"{{"actor":{{{}}}}}"#, members(size / 11)),
            ),
            (
                "model as one escaped string",
                format!(r#"{{"model":"{escaped}"}}"#),
            ),
            ("one escaped member name", format!(r#"{{"{escaped}":1}}"#)),
            (
                "one escaped name in metadata",
                format!(r#"{{"metadata":{{"{escaped}":"v"}}}}"#),
            ),
        ];
        for (label, body) in cases {
            let started = Instant::now();
            let read = Caller::of(body.as_bytes());
            println!("{} MiB, {label}: {:?}", body.len() >> 20, started.elapsed());
            assert_eq!(read.model, None);
        }
    }
}
