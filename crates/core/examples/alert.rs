//! Prints a sample alert: `cargo run -p honeyhook-core --example alert`.

use honeyhook_core::Pass;
use honeyhook_core::alert::{Alert, Finding, Outcome};

fn main() {
    let alert = Alert {
        time_ms: 1_796_000_000_000,
        uid: "hook-server-1796000000000-1",
        enforcement_point: "hook-server",
        request_reference: Some("req_example"),
        finding: Finding::Token {
            token_id: "decoy-001",
            tenant: "default",
            pass: Pass::Base64,
        },
        outcome: Outcome::Denied,
    };
    println!("{}", alert.to_ocsf());
}
