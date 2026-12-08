// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! What an inference hook request says about who and what sent it, for the
//! alert: the account, the application, the session, the model and the
//! request's `metadata`, which becomes labels.
//!
//! The body is read here only when an alert is being written. A request that
//! is allowed never comes this way, so it pays nothing for it.
//!
//! The body can be 64 MiB, and nearly all of that is `messages`. So it is not
//! parsed into a tree: one pass walks the top-level object, keeps the five
//! members wanted and steps over every other value without building it. The
//! pass stops as soon as all five have been seen.
//!
//! Nothing here fails a request. A body that is not a JSON object, or a
//! member that is missing, null or of another type, gives no value. A body
//! that stops being JSON part of the way gives what was read before that.
//! When a member is there twice, the first is the one taken.
//!
//! The values are returned as the request gave them. The caller screens each
//! for tokens before it goes into an alert.

use std::fmt;

use honeyhook_core::alert::CONTEXT_VALUE_MAX_BYTES;
use honeyhook_core::alert::label_key_fits;
use serde::de::DeserializeSeed;
use serde::de::Deserializer;
use serde::de::Error;
use serde::de::IgnoredAny;
use serde::de::MapAccess;
use serde::de::SeqAccess;
use serde::de::Visitor;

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
    /// `metadata`: its members that have a label's key and a string value,
    /// in the order they are written, from among the first
    /// [`METADATA_MEMBERS_READ`].
    pub metadata: Vec<(String, String)>,
}

/// Only this many members of `metadata` are looked at, so that a request
/// cannot make an alert expensive. An alert carries at most 16 labels.
pub const METADATA_MEMBERS_READ: usize = 64;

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
        let mut seen = Seen::default();
        let mut json = serde_json::Deserializer::from_slice(body);
        // An error means the body is not a JSON object, stopped being JSON,
        // or the pass ended early because it had all it wanted. What was
        // read until then stands in every case.
        let _ = Envelope {
            caller: &mut caller,
            seen: &mut seen,
        }
        .deserialize(&mut json);
        caller
    }
}

/// Which of the wanted top-level members have gone by, with or without a
/// usable value.
#[derive(Default)]
struct Seen {
    actor: bool,
    source: bool,
    session_id: bool,
    model: bool,
    metadata: bool,
}

/// The top-level object of the request.
struct Envelope<'c> {
    caller: &'c mut Caller,
    seen: &'c mut Seen,
}

impl<'de> DeserializeSeed<'de> for Envelope<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Envelope<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let Envelope { caller, seen } = self;
        while let Some(key) = map.next_key::<Key>()? {
            // The first of a repeated member is the one taken.
            match key {
                Key::Actor if !seen.actor => {
                    seen.actor = true;
                    caller.actor_id = map.next_value_seed(Member("id"))?;
                }
                Key::Source if !seen.source => {
                    seen.source = true;
                    caller.source_application = map.next_value_seed(Member("application"))?;
                }
                Key::SessionId if !seen.session_id => {
                    seen.session_id = true;
                    caller.session_id = map.next_value::<Text>()?.0;
                }
                Key::Model if !seen.model => {
                    seen.model = true;
                    caller.model = map.next_value::<Text>()?.0;
                }
                Key::Metadata if !seen.metadata => {
                    seen.metadata = true;
                    // Kept as they are read, so that a body that breaks off
                    // inside `metadata` keeps what came before.
                    map.next_value_seed(Metadata(&mut caller.metadata))?;
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
            if seen.actor && seen.source && seen.session_id && seen.model && seen.metadata {
                // Nothing further is wanted: the rest of the body, which may
                // be most of it, is not read.
                return Err(A::Error::custom("done"));
            }
        }
        Ok(())
    }
}

/// A top-level member name: one of the five wanted, or any other.
enum Key {
    Actor,
    Source,
    SessionId,
    Model,
    Metadata,
    Other,
}

impl<'de> serde::Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Key, D::Error> {
        struct Name;
        impl Visitor<'_> for Name {
            type Value = Key;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a member name")
            }

            fn visit_str<E: Error>(self, name: &str) -> Result<Key, E> {
                Ok(match name {
                    "actor" => Key::Actor,
                    "source" => Key::Source,
                    "session_id" => Key::SessionId,
                    "model" => Key::Model,
                    "metadata" => Key::Metadata,
                    _ => Key::Other,
                })
            }
        }
        deserializer.deserialize_str(Name)
    }
}

/// A value that is kept if it is a string short enough for an alert, and
/// stepped over whatever else it is.
struct Text(Option<String>);

impl<'de> serde::Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Text, D::Error> {
        struct Any;
        impl<'de> Visitor<'de> for Any {
            type Value = Text;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any value")
            }

            fn visit_str<E: Error>(self, text: &str) -> Result<Text, E> {
                // A longer value would be left out of the alert anyway, so
                // it is not copied.
                Ok(Text(
                    (text.len() <= CONTEXT_VALUE_MAX_BYTES).then(|| text.to_owned()),
                ))
            }

            fn visit_bool<E: Error>(self, _: bool) -> Result<Text, E> {
                Ok(Text(None))
            }

            fn visit_i64<E: Error>(self, _: i64) -> Result<Text, E> {
                Ok(Text(None))
            }

            fn visit_u64<E: Error>(self, _: u64) -> Result<Text, E> {
                Ok(Text(None))
            }

            fn visit_f64<E: Error>(self, _: f64) -> Result<Text, E> {
                Ok(Text(None))
            }

            fn visit_unit<E: Error>(self) -> Result<Text, E> {
                Ok(Text(None))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Text, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Text(None))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Text, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Text(None))
            }
        }
        deserializer.deserialize_any(Any)
    }
}

/// The members of `metadata` that can be labels, added to `.0`. Anything
/// but an object gives none.
struct Metadata<'c>(&'c mut Vec<(String, String)>);

impl<'de> DeserializeSeed<'de> for Metadata<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Metadata<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut read = 0;
        while let Some(name) = map.next_key::<std::borrow::Cow<'de, str>>()? {
            if read == METADATA_MEMBERS_READ {
                map.next_value::<IgnoredAny>()?;
                continue;
            }
            read += 1;
            // A value that is not a string, or is too long, is skipped.
            if let Some(value) = map.next_value::<Text>()?.0 {
                if label_key_fits(&name) {
                    self.0.push((name.into_owned(), value));
                }
            }
        }
        Ok(())
    }

    fn visit_str<E: Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_bool<E: Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E: Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(())
    }
}

/// The string member `.0` of an object, if the value is an object and has
/// one. The first of a repeated member is the one taken.
struct Member(&'static str);

impl<'de> DeserializeSeed<'de> for Member {
    type Value = Option<String>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Member {
    type Value = Option<String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut found = None;
        let mut seen = false;
        while let Some(name) = map.next_key::<std::borrow::Cow<'de, str>>()? {
            if !seen && name == self.0 {
                seen = true;
                found = map.next_value::<Text>()?.0;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(found)
    }

    fn visit_str<E: Error>(self, _: &str) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_bool<E: Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_i64<E: Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_u64<E: Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_f64<E: Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(None)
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
        // Kept in the order written; the alert sorts them and drops a repeat
        // and an empty value.
        assert_eq!(
            read.metadata,
            [
                pair("team", "payments"),
                pair("env", "prod"),
                pair("team", "again"),
                pair("empty", "")
            ]
        );
        assert_eq!(read.model.as_deref(), Some("example-model"));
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
        // A body that breaks off inside `metadata` keeps what came before.
        let read = caller(r#"{"metadata":{"env":"prod","team":"pay"#);
        assert_eq!(read.metadata, [pair("env", "prod")]);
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

    /// Prints how long the reading takes on a 32 MiB body:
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
    }
}
