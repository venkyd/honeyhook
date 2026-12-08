// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! Delivers honeyhook alerts: to stdout, to a file, or to a webhook.
//!
//! An alert is one line of JSON, built by `honeyhook_core::alert`. Every
//! enforcement point (hook server, gateway, MCP proxy) hands its alerts to an
//! [`Alerts`] value. Each target has its own queue and writer, so a slow
//! receiver does not delay a verdict or delivery to the other targets.
//!
//! # Delivery
//!
//! - Each target can queue [`QUEUE`] alerts. A full queue drops the new alert
//!   for that target, and [`Alerts::send`] returns `false`.
//! - [`Alerts::metrics`] reports queue drops and completed deliveries across
//!   all targets.
//! - A webhook delivery is tried twice, then given up and reported.
//! - A webhook must be a plain `http://` address, such as a collector on the
//!   same host or a sidecar. There is no TLS client here, on purpose: it would
//!   be the largest dependency in the project. Each delivery can be signed the
//!   Standard Webhooks way so the receiver can check where it came from.

use std::fs::File;
use std::fs::OpenOptions;
use std::io::Read;
use std::io::Write;
use std::net::TcpStream;
use std::net::ToSocketAddrs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::mpsc::SyncSender;
use std::thread::JoinHandle;
use std::time::Duration;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::Hmac;
use hmac::Mac;
use sha2::Sha256;

/// How many alerts can wait to be written per target.
pub const QUEUE: usize = 1024;

/// How long one webhook delivery may take to connect, send and be answered.
const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(5);

/// How many times a webhook delivery is tried.
const WEBHOOK_ATTEMPTS: usize = 2;

/// Where alerts go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// One line per alert on standard output.
    Stdout,
    /// One line per alert appended to a file. The file is created readable by
    /// its owner only.
    File(PathBuf),
    /// One HTTP POST per alert.
    Webhook(Webhook),
}

impl Target {
    /// Reads a target as written on a command line: `stdout`, `file:<path>`,
    /// or an `http://` address.
    pub fn parse(text: &str) -> Result<Target, String> {
        if text == "stdout" {
            return Ok(Target::Stdout);
        }
        if let Some(path) = text.strip_prefix("file:") {
            if path.is_empty() {
                return Err(
                    "file: needs a path, as in file:/var/log/honeyhook/alerts.jsonl".into(),
                );
            }
            return Ok(Target::File(PathBuf::from(path)));
        }
        if text.starts_with("http://") || text.starts_with("https://") {
            return Webhook::parse(text).map(Target::Webhook);
        }
        Err(format!(
            "`{text}` is not an alert target: use stdout, file:<path> or http://host:port/path"
        ))
    }
}

/// An HTTP address that receives alerts.
#[derive(Clone, PartialEq, Eq)]
pub struct Webhook {
    host: String,
    port: u16,
    path: String,
    key: Option<Vec<u8>>,
}

impl Webhook {
    /// Reads an `http://host[:port][/path]` address.
    pub fn parse(url: &str) -> Result<Webhook, String> {
        if url.starts_with("https://") {
            return Err(
                "an alert webhook must be an http:// address: this build has no TLS client. \
                 Send alerts to a collector on the same host, or write them to a file and ship that"
                    .into(),
            );
        }
        let bad = || format!("`{url}` is not an http://host:port/path address");
        let rest = url.strip_prefix("http://").ok_or_else(bad)?;
        let (authority, path) = match rest.find('/') {
            Some(slash) => rest.split_at(slash),
            None => (rest, "/"),
        };
        if authority.is_empty()
            || authority.contains('@')
            || path.bytes().any(|b| b.is_ascii_control() || b == b' ')
        {
            return Err(bad());
        }
        // `[::1]:9000` or `host:9000` or `host`.
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !port.contains(']') => {
                (host, port.parse::<u16>().map_err(|_| bad())?)
            }
            _ => (authority, 80),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() || host.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err(bad());
        }
        Ok(Webhook {
            host: host.to_string(),
            port,
            path: path.to_string(),
            key: None,
        })
    }

    /// Signs every delivery with this `whsec_...` secret, the Standard
    /// Webhooks way: the receiver checks the `webhook-signature` header
    /// against the HMAC-SHA256 of `{webhook-id}.{webhook-timestamp}.{body}`.
    pub fn signed_with(mut self, secret: &str) -> Result<Webhook, String> {
        let key = secret
            .strip_prefix("whsec_")
            .and_then(|encoded| B64.decode(encoded).ok())
            .filter(|key| !key.is_empty())
            .ok_or("the alert signing secret must be whsec_ followed by the base64 key")?;
        self.key = Some(key);
        Ok(self)
    }

    /// Whether deliveries are signed.
    pub fn is_signed(&self) -> bool {
        self.key.is_some()
    }

    /// The address, for a log line.
    pub fn address(&self) -> String {
        format!("http://{}:{}{}", self.host, self.port, self.path)
    }

    /// One delivery. `sequence` makes the message id unique.
    fn post(&self, event: &str, sequence: u64) -> Result<(), String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let id = format!("msg_{now}_{sequence}");
        let mut request = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nwebhook-id: {id}\r\nwebhook-timestamp: {now}\r\n",
            self.path,
            self.host,
            event.len()
        );
        if let Some(key) = &self.key {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(key).map_err(|_| "bad signing key".to_string())?;
            mac.update(format!("{id}.{now}.").as_bytes());
            mac.update(event.as_bytes());
            let signature = B64.encode(mac.finalize().into_bytes());
            request.push_str(&format!("webhook-signature: v1,{signature}\r\n"));
        }
        request.push_str("\r\n");

        let io = |error: std::io::Error| error.to_string();
        let address = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(io)?
            .next()
            .ok_or("the host has no address")?;
        let mut stream = TcpStream::connect_timeout(&address, WEBHOOK_TIMEOUT).map_err(io)?;
        stream.set_read_timeout(Some(WEBHOOK_TIMEOUT)).map_err(io)?;
        stream
            .set_write_timeout(Some(WEBHOOK_TIMEOUT))
            .map_err(io)?;
        stream.write_all(request.as_bytes()).map_err(io)?;
        stream.write_all(event.as_bytes()).map_err(io)?;
        // The status line is all that is needed: `HTTP/1.1 204 No Content`.
        let mut reply = [0u8; 64];
        let mut filled = 0;
        while filled < reply.len() && !reply[..filled].contains(&b'\n') {
            match stream.read(&mut reply[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(error) => return Err(io(error)),
            }
        }
        let line = String::from_utf8_lossy(&reply[..filled]);
        let status = line.split(' ').nth(1).unwrap_or_default();
        if status.len() == 3 && status.starts_with('2') {
            Ok(())
        } else {
            Err(format!(
                "the receiver answered `{}`",
                line.lines().next().unwrap_or_default()
            ))
        }
    }
}

/// Leaves the signing key out.
impl std::fmt::Debug for Webhook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Webhook")
            .field("address", &self.address())
            .field("signed", &self.is_signed())
            .finish()
    }
}

/// An opened target.
enum Sink {
    Stdout,
    File(PathBuf, File),
    Webhook(Webhook),
}

impl Sink {
    fn open(target: Target) -> Result<Sink, String> {
        match target {
            Target::Stdout => Ok(Sink::Stdout),
            Target::Webhook(webhook) => Ok(Sink::Webhook(webhook)),
            Target::File(path) => {
                let mut options = OpenOptions::new();
                options.append(true).create(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                let file = options
                    .open(&path)
                    .map_err(|error| format!("{}: {error}", path.display()))?;
                Ok(Sink::File(path, file))
            }
        }
    }

    fn name(&self) -> String {
        match self {
            Sink::Stdout => "stdout".to_string(),
            Sink::File(path, _) => path.display().to_string(),
            Sink::Webhook(webhook) => webhook.address(),
        }
    }

    fn write(&mut self, event: &str, sequence: u64) -> Result<(), String> {
        match self {
            Sink::Stdout => {
                let mut out = std::io::stdout().lock();
                writeln!(out, "{event}")
                    .and_then(|()| out.flush())
                    .map_err(|e| e.to_string())
            }
            // One write per event, so lines from two processes appending to
            // the same file do not interleave.
            Sink::File(_, file) => file
                .write_all(format!("{event}\n").as_bytes())
                .map_err(|e| e.to_string()),
            Sink::Webhook(webhook) => {
                let mut last = String::new();
                for attempt in 0..WEBHOOK_ATTEMPTS {
                    if attempt > 0 {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    match webhook.post(event, sequence) {
                        Ok(()) => return Ok(()),
                        Err(error) => last = error,
                    }
                }
                Err(last)
            }
        }
    }
}

/// Cumulative delivery attempts across all targets. One alert sent to two
/// targets counts twice. The counters can advance while a snapshot is read.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryMetrics {
    /// Alerts accepted into a target's queue.
    pub queued: u64,
    /// Alerts dropped because a target's queue was full or closed.
    pub queue_dropped: u64,
    /// Alerts successfully written to a target.
    pub delivered: u64,
    /// Alerts that could not be written after the target's retry policy.
    pub delivery_failed: u64,
}

#[derive(Default)]
struct DeliveryCounters {
    queued: AtomicU64,
    queue_dropped: AtomicU64,
    delivered: AtomicU64,
    delivery_failed: AtomicU64,
}

/// The running alert writers. Cheap to share by reference between threads.
pub struct Alerts {
    senders: Vec<SyncSender<(u64, Arc<str>)>>,
    workers: Vec<JoinHandle<()>>,
    sequence: AtomicU64,
    counters: Arc<DeliveryCounters>,
}

impl Alerts {
    /// Opens the targets and starts one writer thread per target.
    ///
    /// `report` is called, on a writer thread, with a line describing each
    /// alert that could not be written. That line never holds the alert.
    /// Fails if a file cannot be opened; a webhook is not contacted until the
    /// first alert.
    pub fn start(
        targets: Vec<Target>,
        report: impl Fn(&str) + Send + 'static,
    ) -> Result<Alerts, String> {
        let sinks = targets
            .into_iter()
            .map(Sink::open)
            .collect::<Result<Vec<_>, _>>()?;
        let report = Arc::new(Mutex::new(report));
        let mut alerts = Alerts {
            senders: Vec::with_capacity(sinks.len()),
            workers: Vec::with_capacity(sinks.len()),
            sequence: AtomicU64::new(0),
            counters: Arc::new(DeliveryCounters::default()),
        };
        for mut sink in sinks {
            let counters = Arc::clone(&alerts.counters);
            let report = Arc::clone(&report);
            let (sender, receiver) = std::sync::mpsc::sync_channel::<(u64, Arc<str>)>(QUEUE);
            let worker = std::thread::Builder::new()
                .name("honeyhook-alerts".into())
                .spawn(move || {
                    for (sequence, event) in receiver {
                        if let Err(error) = sink.write(&event, sequence) {
                            counters.delivery_failed.fetch_add(1, Ordering::Relaxed);
                            let report = report.lock().unwrap_or_else(|e| e.into_inner());
                            report(&format!("alert not written to {}: {error}", sink.name()));
                        } else {
                            counters.delivered.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                })
                .map_err(|error| format!("cannot start an alert writer: {error}"))?;
            alerts.senders.push(sender);
            alerts.workers.push(worker);
        }
        Ok(alerts)
    }

    /// Queues one alert, a single line of JSON, for each configured target.
    /// Never waits for a writer. Returns `false` if any queue dropped the alert.
    pub fn send(&self, event: String) -> bool {
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        let event: Arc<str> = event.into();
        let mut accepted = true;
        for sender in &self.senders {
            if sender.try_send((sequence, Arc::clone(&event))).is_ok() {
                self.counters.queued.fetch_add(1, Ordering::Relaxed);
            } else {
                self.counters.queue_dropped.fetch_add(1, Ordering::Relaxed);
                accepted = false;
            }
        }
        accepted
    }

    /// Reads the delivery counters without waiting for a writer.
    pub fn metrics(&self) -> DeliveryMetrics {
        DeliveryMetrics {
            queued: self.counters.queued.load(Ordering::Relaxed),
            queue_dropped: self.counters.queue_dropped.load(Ordering::Relaxed),
            delivered: self.counters.delivered.load(Ordering::Relaxed),
            delivery_failed: self.counters.delivery_failed.load(Ordering::Relaxed),
        }
    }

    /// Drains the queues, then stops the writers.
    pub fn close(mut self) {
        self.finish();
    }

    fn finish(&mut self) {
        self.senders.clear();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

impl Drop for Alerts {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::Mutex;

    use super::*;

    const KEY: &[u8] = b"alert-signing-key";
    const SECRET: &str = "whsec_YWxlcnQtc2lnbmluZy1rZXk="; // base64 of KEY

    fn temp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("honeyhook-alert-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    /// Collects what the writer reports.
    fn reports() -> (Arc<Mutex<Vec<String>>>, impl Fn(&str) + Send + 'static) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        (lines, move |line: &str| {
            sink.lock().unwrap().push(line.to_string())
        })
    }

    /// A receiver that answers each of `replies` in turn and returns the
    /// requests it got.
    fn receiver(replies: Vec<&'static str>) -> (u16, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for reply in replies {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                loop {
                    let n = stream.read(&mut buffer).unwrap();
                    request.extend_from_slice(&buffer[..n]);
                    let text = String::from_utf8_lossy(&request).to_string();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let length: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .unwrap()
                            .parse()
                            .unwrap();
                        if body.len() >= length {
                            break;
                        }
                    }
                    assert!(n > 0, "the request ended early");
                }
                stream.write_all(reply.as_bytes()).unwrap();
                requests.push(String::from_utf8(request).unwrap());
            }
            requests
        });
        (port, handle)
    }

    #[test]
    fn targets_parse() {
        assert_eq!(Target::parse("stdout"), Ok(Target::Stdout));
        assert_eq!(
            Target::parse("file:/var/log/alerts.jsonl"),
            Ok(Target::File(PathBuf::from("/var/log/alerts.jsonl")))
        );
        let Ok(Target::Webhook(webhook)) = Target::parse("http://collector:9000/alerts?x=1") else {
            panic!("an http address is a webhook");
        };
        assert_eq!(webhook.address(), "http://collector:9000/alerts?x=1");
        assert_eq!(
            Webhook::parse("http://collector").unwrap().address(),
            "http://collector:80/"
        );
        assert_eq!(
            Webhook::parse("http://[::1]:9000/a").unwrap().address(),
            "http://::1:9000/a"
        );
    }

    #[test]
    fn bad_targets_are_refused_with_a_reason() {
        assert!(
            Target::parse("https://collector/alerts")
                .unwrap_err()
                .contains("no TLS client")
        );
        for bad in [
            "syslog",
            "file:",
            "http://",
            "http:///path",
            "http://user@host/",
            "http://host:notaport/",
            "http://host:99999/",
            "http://host/a b",
            "http://host/a\r\nX-Injected: 1",
        ] {
            assert!(Target::parse(bad).is_err(), "{bad}");
        }
        assert!(
            Webhook::parse("http://h")
                .unwrap()
                .signed_with("not-a-secret")
                .is_err()
        );
        assert!(
            Webhook::parse("http://h")
                .unwrap()
                .signed_with("whsec_")
                .is_err()
        );
    }

    #[test]
    fn a_file_gets_one_line_per_alert_and_is_private() {
        let path = temp_path("alerts.jsonl");
        let _ = std::fs::remove_file(&path);
        let (lines, report) = reports();
        let alerts = Alerts::start(vec![Target::File(path.clone())], report).unwrap();
        assert!(alerts.send(r#"{"n":1}"#.to_string()));
        assert!(alerts.send(r#"{"n":2}"#.to_string()));
        alerts.close();

        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{\"n\":1}\n{\"n\":2}\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // A second writer appends; it does not start the file again.
        let alerts = Alerts::start(vec![Target::File(path.clone())], |_| {}).unwrap();
        alerts.send(r#"{"n":3}"#.to_string());
        alerts.close();
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 3);
        assert!(lines.lock().unwrap().is_empty());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_file_that_cannot_be_opened_fails_at_start() {
        let target = Target::File(temp_path("no-such-directory").join("alerts.jsonl"));
        let error = Alerts::start(vec![target], |_| {}).err().unwrap();
        assert!(error.contains("alerts.jsonl"), "{error}");
    }

    #[test]
    fn a_webhook_delivery_is_a_signed_post() {
        let (port, received) = receiver(vec!["HTTP/1.1 204 No Content\r\n\r\n"]);
        let webhook = Webhook::parse(&format!("http://127.0.0.1:{port}/alerts"))
            .unwrap()
            .signed_with(SECRET)
            .unwrap();
        let (lines, report) = reports();
        let alerts = Alerts::start(vec![Target::Webhook(webhook)], report).unwrap();
        let event = r#"{"class_uid":2004}"#;
        assert!(alerts.send(event.to_string()));
        alerts.close();

        let requests = received.join().unwrap();
        let (head, body) = requests[0].split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("POST /alerts HTTP/1.1\r\n"));
        assert!(head.contains("Content-Type: application/json\r\n"));
        assert_eq!(body, event);
        let header = |name: &str| {
            head.lines()
                .find_map(|l| l.strip_prefix(&format!("{name}: ")))
                .unwrap()
                .to_string()
        };
        let (id, timestamp) = (header("webhook-id"), header("webhook-timestamp"));
        let mut mac = Hmac::<Sha256>::new_from_slice(KEY).unwrap();
        mac.update(format!("{id}.{timestamp}.{body}").as_bytes());
        let expected = format!("v1,{}", B64.encode(mac.finalize().into_bytes()));
        assert_eq!(header("webhook-signature"), expected);
        assert!(lines.lock().unwrap().is_empty());
    }

    #[test]
    fn an_unsigned_webhook_sends_no_signature() {
        let (port, received) = receiver(vec!["HTTP/1.1 200 OK\r\n\r\n"]);
        let webhook = Webhook::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let alerts = Alerts::start(vec![Target::Webhook(webhook)], |_| {}).unwrap();
        alerts.send("{}".to_string());
        alerts.close();
        assert!(!received.join().unwrap()[0].contains("webhook-signature"));
    }

    #[test]
    fn a_failed_delivery_is_tried_again_then_reported_without_the_alert() {
        // Refused twice: both attempts are used up.
        let refuse = "HTTP/1.1 500 Internal Server Error\r\n\r\n";
        let (port, received) = receiver(vec![refuse, refuse]);
        let webhook = Webhook::parse(&format!("http://127.0.0.1:{port}/alerts")).unwrap();
        let (lines, report) = reports();
        let alerts = Alerts::start(vec![Target::Webhook(webhook)], report).unwrap();
        alerts.send(r#"{"secret-looking":"content"}"#.to_string());
        let counters = Arc::clone(&alerts.counters);
        alerts.close();

        assert_eq!(received.join().unwrap().len(), 2);
        assert_eq!(counters.delivery_failed.load(Ordering::Relaxed), 1);
        assert_eq!(counters.delivered.load(Ordering::Relaxed), 0);
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].contains("alert not written to http://127.0.0.1"),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains("500"));
        assert!(!lines[0].contains("secret-looking"));
    }

    #[test]
    fn a_delivery_that_fails_once_succeeds_on_the_second_try() {
        let (port, received) = receiver(vec![
            "HTTP/1.1 503 Service Unavailable\r\n\r\n",
            "HTTP/1.1 202 Accepted\r\n\r\n",
        ]);
        let webhook = Webhook::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let (lines, report) = reports();
        let alerts = Alerts::start(vec![Target::Webhook(webhook)], report).unwrap();
        alerts.send("{}".to_string());
        alerts.close();
        assert_eq!(received.join().unwrap().len(), 2);
        assert!(lines.lock().unwrap().is_empty());
    }

    #[test]
    fn every_target_gets_every_alert() {
        let path = temp_path("both.jsonl");
        let _ = std::fs::remove_file(&path);
        let (port, received) = receiver(vec!["HTTP/1.1 204 No Content\r\n\r\n"]);
        let webhook = Webhook::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let targets = vec![Target::File(path.clone()), Target::Webhook(webhook)];
        let alerts = Alerts::start(targets, |_| {}).unwrap();
        alerts.send(r#"{"n":1}"#.to_string());
        let counters = Arc::clone(&alerts.counters);
        alerts.close();
        assert_eq!(counters.delivered.load(Ordering::Relaxed), 2);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"n\":1}\n");
        assert!(received.join().unwrap()[0].ends_with(r#"{"n":1}"#));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_full_queue_drops_only_for_its_own_target() {
        let (busy, busy_queue) = std::sync::mpsc::sync_channel(1);
        let (open, open_queue) = std::sync::mpsc::sync_channel(2);
        let alerts = Alerts {
            senders: vec![busy, open],
            workers: Vec::new(),
            sequence: AtomicU64::new(0),
            counters: Arc::new(DeliveryCounters::default()),
        };

        assert!(alerts.send("first".into()));
        assert!(!alerts.send("second".into()));
        assert_eq!(&*busy_queue.try_recv().unwrap().1, "first");
        assert_eq!(&*open_queue.try_recv().unwrap().1, "first");
        assert_eq!(&*open_queue.try_recv().unwrap().1, "second");
        assert_eq!(
            alerts.metrics(),
            DeliveryMetrics {
                queued: 3,
                queue_dropped: 1,
                ..DeliveryMetrics::default()
            }
        );
    }

    #[test]
    fn debug_output_leaves_the_signing_key_out() {
        let webhook = Webhook::parse("http://h/")
            .unwrap()
            .signed_with(SECRET)
            .unwrap();
        let shown = format!("{webhook:?}");
        assert!(shown.contains("signed: true"));
        assert!(!shown.contains("YWxlcnQ") && !shown.contains("97, 108"));
    }
}
