//! Alerts: one event for each request that was denied or could not be fully
//! screened, in the [OCSF](https://schema.ocsf.io) Detection Finding format.
//!
//! This module only builds the event. Writing it somewhere is the host's job,
//! because the core has no file or network code.
//!
//! An event never holds token text. It names the token by its id.
//!
//! ```
//! use honeyhook_core::alert::{Alert, Finding, Outcome};
//! use honeyhook_core::{Matcher, Registry};
//!
//! let registry = Registry::from_token_list("hh9f2c61d07ab34e5c8a1f6b3d")?;
//! let matcher = Matcher::for_registry(&registry)?;
//! let verdict = matcher.scan(b"KEY=hh9f2c61d07ab34e5c8a1f6b3d");
//!
//! if let Some(finding) = Finding::from_verdict(&verdict) {
//!     let alert = Alert {
//!         time_ms: 1_796_000_000_000,
//!         uid: "hook-server-1",
//!         enforcement_point: "hook-server",
//!         request_reference: Some("req_123"),
//!         finding,
//!         outcome: Outcome::Denied,
//!     };
//!     let event = alert.to_ocsf();
//!     assert!(event.contains(r#""token_id":"canary-1""#));
//!     assert!(!event.contains("hh9f2c61d07ab34e5c8a1f6b3d"));
//! }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use serde_json::json;

use crate::verdict::{Pass, Verdict};

/// The OCSF schema version the events follow.
pub const OCSF_VERSION: &str = "1.3.0";

/// What a scan found that is worth an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Finding<'a> {
    /// A token was found.
    Token {
        /// Id of the token. Not the token itself.
        token_id: &'a str,
        /// Tenant the token belongs to.
        tenant: &'a str,
        /// The pass that found it.
        pass: Pass,
    },
    /// The decoding passes hit a limit, so the request was not fully screened.
    NotFullyScreened,
}

impl<'a> Finding<'a> {
    /// The finding in a verdict, or `None` for an allow.
    pub fn from_verdict(verdict: &Verdict<'a>) -> Option<Self> {
        match verdict {
            Verdict::Allow => None,
            Verdict::Deny(hit) => Some(Self::Token {
                token_id: hit.token_id(),
                tenant: hit.tenant(),
                pass: hit.pass(),
            }),
            // An exceeded budget, or an outcome this build does not know:
            // either way the request was not fully screened.
            _ => Some(Self::NotFullyScreened),
        }
    }
}

/// What the enforcement point did with the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// The request was stopped.
    Denied,
    /// The request went ahead although something was found, because the
    /// enforcement point is set to fail open.
    Allowed,
    /// The request went ahead because the enforcement point is in dry-run
    /// mode. It would otherwise have been stopped.
    DryRun,
}

/// One alert, ready to be written as an OCSF event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alert<'a> {
    /// When the request was screened, in milliseconds since the Unix epoch.
    pub time_ms: u64,
    /// An id for this event, unique at its enforcement point.
    pub uid: &'a str,
    /// Which component raised the alert, such as `hook-server`.
    pub enforcement_point: &'a str,
    /// The request's own id, if it has one, so the alert can be matched to
    /// the caller's records.
    pub request_reference: Option<&'a str>,
    /// What was found.
    pub finding: Finding<'a>,
    /// What was done about it.
    pub outcome: Outcome,
}

impl Alert<'_> {
    /// The alert as one line of JSON: an OCSF Detection Finding (class 2004)
    /// with the security control profile.
    ///
    /// honeyhook's own fields (token id, tenant, pass, enforcement point,
    /// dry-run) are under `unmapped`, where OCSF puts what it has no
    /// attribute for.
    pub fn to_ocsf(&self) -> String {
        self.to_ocsf_with_verdict_reference(None)
    }

    /// Adds an opaque verdict reference under `unmapped.verdict_reference_id`
    /// for joining this event with the caller's enforcement record.
    pub fn to_ocsf_with_verdict_reference(&self, reference: Option<&str>) -> String {
        let (title, desc, severity_id, severity) = match self.finding {
            Finding::Token { .. } => (
                "Honeytoken found in an agent request",
                "Screened content held a planted decoy secret.",
                4,
                "High",
            ),
            Finding::NotFullyScreened => (
                "Agent request not fully screened for honeytokens",
                "Screening could not finish within the configured limits.",
                3,
                "Medium",
            ),
        };
        let (action_id, action, disposition_id, disposition) = match self.outcome {
            Outcome::Denied => (2, "Denied", 2, "Blocked"),
            Outcome::Allowed => (1, "Allowed", 1, "Allowed"),
            Outcome::DryRun => (1, "Allowed", 17, "Logged"),
        };
        let mut unmapped = json!({
            "enforcement_point": self.enforcement_point,
            "dry_run": self.outcome == Outcome::DryRun,
        });
        if let Some(reference) = reference {
            unmapped["verdict_reference_id"] = json!(reference);
        }
        let mut analytic_uid = "decode-budget";
        if let Finding::Token {
            token_id,
            tenant,
            pass,
        } = self.finding
        {
            unmapped["token_id"] = json!(token_id);
            unmapped["tenant"] = json!(tenant);
            unmapped["pass"] = json!(pass.name());
            analytic_uid = pass.name();
        }
        let mut metadata = json!({
            "version": OCSF_VERSION,
            "uid": self.uid,
            "profiles": ["security_control"],
            "product": {
                "name": "honeyhook",
                "vendor_name": "honeyhook",
                "version": env!("CARGO_PKG_VERSION"),
            },
        });
        if let Some(reference) = self.request_reference {
            metadata["correlation_uid"] = json!(reference);
        }
        json!({
            "class_uid": 2004,
            "class_name": "Detection Finding",
            "category_uid": 2,
            "category_name": "Findings",
            "activity_id": 1,
            "activity_name": "Create",
            "type_uid": 200_401,
            "type_name": "Detection Finding: Create",
            "time": self.time_ms,
            "severity_id": severity_id,
            "severity": severity,
            "status_id": 1,
            "status": "New",
            "action_id": action_id,
            "action": action,
            "disposition_id": disposition_id,
            "disposition": disposition,
            "message": title,
            "metadata": metadata,
            "finding_info": {
                "uid": self.uid,
                "title": title,
                "desc": desc,
                "types": ["Honeytoken"],
                "created_time": self.time_ms,
                "analytic": {
                    "name": "honeyhook matcher",
                    "uid": analytic_uid,
                    "type_id": 1,
                    "type": "Rule",
                },
            },
            "unmapped": unmapped,
        })
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;
    use crate::matcher::{Limits, Matcher, Passes};
    use crate::registry::Registry;

    const TOKEN: &str = "hh9f2c61d07ab34e5c8a1f6b3d";

    fn alert(finding: Finding<'_>, outcome: Outcome) -> Value {
        let alert = Alert {
            time_ms: 1_796_000_000_123,
            uid: "event-7",
            enforcement_point: "hook-server",
            request_reference: Some("req_abc"),
            finding,
            outcome,
        };
        let line = alert.to_ocsf();
        assert!(!line.contains('\n'), "one event is one line");
        serde_json::from_str(&line).unwrap()
    }

    fn token_finding() -> Finding<'static> {
        Finding::Token {
            token_id: "decoy-001",
            tenant: "default",
            pass: Pass::Base64,
        }
    }

    #[test]
    fn a_deny_is_a_blocked_high_severity_detection_finding() {
        let event = alert(token_finding(), Outcome::Denied);
        assert_eq!(event["class_uid"], 2004);
        assert_eq!(event["category_uid"], 2);
        // type_uid is class_uid * 100 + activity_id.
        assert_eq!(event["type_uid"], 2004 * 100 + 1);
        assert_eq!(event["time"], 1_796_000_000_123u64);
        assert_eq!(event["severity_id"], 4);
        assert_eq!(
            (&event["action_id"], &event["action"]),
            (&json!(2), &json!("Denied"))
        );
        assert_eq!(event["disposition"], "Blocked");
        assert_eq!(event["metadata"]["version"], OCSF_VERSION);
        assert_eq!(event["metadata"]["correlation_uid"], "req_abc");
        assert_eq!(event["finding_info"]["uid"], "event-7");
        assert_eq!(event["finding_info"]["analytic"]["uid"], "base64");
        assert_eq!(
            event["unmapped"],
            json!({
                "enforcement_point": "hook-server",
                "dry_run": false,
                "token_id": "decoy-001",
                "tenant": "default",
                "pass": "base64",
            })
        );
    }

    #[test]
    fn dry_run_is_allowed_and_logged() {
        let event = alert(token_finding(), Outcome::DryRun);
        assert_eq!(event["action"], "Allowed");
        assert_eq!(
            (&event["disposition_id"], &event["disposition"]),
            (&json!(17), &json!("Logged"))
        );
        assert_eq!(event["unmapped"]["dry_run"], true);
    }

    #[test]
    fn an_unscreened_request_is_medium_severity_and_names_no_token() {
        for (outcome, disposition) in [(Outcome::Denied, "Blocked"), (Outcome::Allowed, "Allowed")]
        {
            let event = alert(Finding::NotFullyScreened, outcome);
            assert_eq!(event["severity"], "Medium");
            assert_eq!(event["disposition"], disposition);
            assert_eq!(event["finding_info"]["analytic"]["uid"], "decode-budget");
            assert!(event["unmapped"].get("token_id").is_none());
        }
    }

    #[test]
    fn a_missing_request_reference_is_left_out() {
        let alert = Alert {
            time_ms: 1,
            uid: "e",
            enforcement_point: "gateway",
            request_reference: None,
            finding: Finding::NotFullyScreened,
            outcome: Outcome::Denied,
        };
        let event: Value = serde_json::from_str(&alert.to_ocsf()).unwrap();
        assert!(event["metadata"].get("correlation_uid").is_none());
    }

    #[test]
    fn text_from_the_request_is_escaped() {
        let alert = Alert {
            time_ms: 1,
            uid: "e",
            enforcement_point: "hook-server",
            request_reference: Some("req\"},\n{\"injected\":true"),
            finding: Finding::NotFullyScreened,
            outcome: Outcome::Denied,
        };
        let line = alert.to_ocsf();
        assert!(!line.contains('\n'));
        let event: Value = serde_json::from_str(&line).unwrap();
        assert!(event.get("injected").is_none());
        assert_eq!(
            event["metadata"]["correlation_uid"],
            "req\"},\n{\"injected\":true"
        );
    }

    #[test]
    fn findings_come_from_verdicts_and_never_hold_the_token() {
        let registry = Registry::from_token_list(TOKEN).unwrap();
        let matcher = Matcher::for_registry(&registry).unwrap();
        assert_eq!(Finding::from_verdict(&matcher.scan(b"clean")), None);

        let verdict = matcher.scan(TOKEN.as_bytes());
        let finding = Finding::from_verdict(&verdict).unwrap();
        assert_eq!(
            finding,
            Finding::Token {
                token_id: "canary-1",
                tenant: "default",
                pass: Pass::Exact
            }
        );
        let line = Alert {
            time_ms: 1,
            uid: "e",
            enforcement_point: "hook-server",
            request_reference: None,
            finding,
            outcome: Outcome::Denied,
        }
        .to_ocsf();
        assert!(!line.contains(TOKEN));

        let tight = matcher.with_passes(Passes::ALL).with_limits(Limits {
            max_depth: 2,
            max_decoded_bytes: 4,
            max_time: None,
        });
        let verdict = tight.scan("QUJD".repeat(40).as_bytes());
        assert_eq!(
            Finding::from_verdict(&verdict),
            Some(Finding::NotFullyScreened)
        );
    }
}
