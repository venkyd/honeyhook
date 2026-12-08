// Copyright 2026 The honeyhook authors
// SPDX-License-Identifier: Apache-2.0

//! The command-line options every enforcement point has.

use std::time::Duration;

use honeyhook_alert::Target;
use honeyhook_core::Limits;
use honeyhook_core::Passes;
use honeyhook_core::alert::AlertLabels;
use honeyhook_core::signature::PublicKey;

use crate::BudgetPolicy;
use crate::EXPIRY_WARNING_DAYS;
use crate::TokenSource;

/// The decoding passes may take this long per scan unless `--decode-time-ms`
/// says otherwise. Half the longest verdict timeout an organization can set
/// for an Inference hook.
pub const DECODE_TIME: Duration = Duration::from_secs(5);

/// One `--name` or `--name=value` argument, and the arguments after it, from
/// which it takes its value when it has none inline.
pub struct Flag<'a> {
    name: &'a str,
    inline: Option<&'a str>,
    rest: &'a mut dyn Iterator<Item = String>,
    usage: &'a str,
}

impl<'a> Flag<'a> {
    /// `arg`: the argument, which starts with `--`. `rest`: the arguments
    /// that follow it. `usage`: the program's usage text, shown when the
    /// option's value is missing.
    pub fn new(
        arg: &'a str,
        rest: &'a mut dyn Iterator<Item = String>,
        usage: &'a str,
    ) -> Flag<'a> {
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (arg, None),
        };
        Flag {
            name,
            inline,
            rest,
            usage,
        }
    }

    /// The option's name, with its dashes and without any `=value`.
    pub fn name(&self) -> &'a str {
        self.name
    }

    /// The option's value: what follows `=`, or else the next argument.
    pub fn value(&mut self) -> Result<String, String> {
        let (name, usage) = (self.name, self.usage);
        self.inline
            .map(str::to_string)
            .or_else(|| self.rest.next())
            .ok_or(format!("{name} needs a value\n{usage}"))
    }

    /// The option's value as a whole number.
    pub fn number(&mut self) -> Result<u64, String> {
        let text = self.value()?;
        text.parse::<u64>()
            .map_err(|_| format!("{} needs a whole number, not `{text}`", self.name))
    }
}

/// The options every enforcement point has, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// `--manifest`: the tokens file is a JSON manifest, not a token list.
    /// Also set by `--manifest-key`.
    pub manifest: bool,
    /// `--manifest-key`: the file holding the public key the manifest must be
    /// signed with, if any.
    pub manifest_key: Option<String>,
    /// `--dry-run`: stop nothing, and report what would have been stopped.
    pub dry_run: bool,
    /// `--passes`: the decoding passes to run.
    pub passes: Passes,
    /// `--on-budget-exceeded`, if given.
    pub on_budget: Option<BudgetPolicy>,
    /// `--decode-limit-mib`, `--decode-time-ms` and `--decode-depth`.
    pub limits: Limits,
    /// `--alerts`: where alerts are written; empty means nowhere.
    pub alerts: Vec<Target>,
    /// `--reload-secs`: how often to look for a changed tokens file; `None`
    /// means never.
    pub reload: Option<Duration>,
    /// `--expiry-warning-days`: how many days ahead of a token's expiry date
    /// the log starts to warn about it; 0 means no expiry warnings.
    pub expiry_warning_days: u32,
}

impl Default for Options {
    fn default() -> Options {
        Options::new()
    }
}

impl Options {
    /// What applies when no option is given: a token list, the exact search
    /// only, and [`DECODE_TIME`] for the decoding passes should they be on.
    pub fn new() -> Options {
        Options {
            manifest: false,
            manifest_key: None,
            dry_run: false,
            passes: Passes::EXACT,
            on_budget: None,
            limits: Limits {
                max_time: Some(DECODE_TIME),
                ..Limits::default()
            },
            alerts: Vec::new(),
            reload: None,
            expiry_warning_days: EXPIRY_WARNING_DAYS,
        }
    }

    /// Takes `flag` if it is one of the shared options. Returns `false`, with
    /// nothing changed, if it is not: the option is then the program's own,
    /// or unknown.
    pub fn accept(&mut self, flag: &mut Flag<'_>) -> Result<bool, String> {
        match flag.name() {
            "--manifest" => self.manifest = true,
            "--manifest-key" => {
                self.manifest_key = Some(flag.value()?);
                self.manifest = true;
            }
            "--dry-run" => self.dry_run = true,
            "--passes" => self.passes = parse_passes(&flag.value()?)?,
            "--on-budget-exceeded" => {
                self.on_budget = Some(match flag.value()?.as_str() {
                    "allow" => BudgetPolicy::Allow,
                    "deny" => BudgetPolicy::Deny,
                    _ => return Err("--on-budget-exceeded must be allow or deny".into()),
                })
            }
            "--decode-limit-mib" => {
                let mib = usize::try_from(flag.number()?).unwrap_or(usize::MAX);
                self.limits.max_decoded_bytes = mib.saturating_mul(1 << 20);
            }
            "--decode-time-ms" => {
                self.limits.max_time = Some(Duration::from_millis(flag.number()?));
            }
            "--decode-depth" => {
                self.limits.max_depth = u8::try_from(flag.number()?).unwrap_or(u8::MAX);
            }
            "--alerts" => self.alerts.push(Target::parse(&flag.value()?)?),
            "--reload-secs" => {
                let secs = flag.number()?;
                if secs == 0 {
                    return Err("--reload-secs must be 1 or more".into());
                }
                self.reload = Some(Duration::from_secs(secs));
            }
            "--expiry-warning-days" => {
                self.expiry_warning_days = u32::try_from(flag.number()?).unwrap_or(u32::MAX);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Refuses decoding passes without a policy for when they cannot finish.
    /// `subject`: what the program screens, as in "such a request".
    pub fn require_budget_policy(&self, subject: &str) -> Result<(), String> {
        if self.passes != Passes::EXACT && self.on_budget.is_none() {
            return Err(format!(
                "--passes turns on decoding, and decoding can hit its limits before it finishes: \
                 say what happens to such a {subject} with --on-budget-exceeded allow or \
                 --on-budget-exceeded deny"
            ));
        }
        Ok(())
    }

    /// The tokens file at `path` as these options describe it. With
    /// `--manifest-key` this reads the public key, and fails if the key file
    /// cannot be read or does not hold a key.
    pub fn token_source(&self, path: &str) -> Result<TokenSource, String> {
        let Some(key_path) = &self.manifest_key else {
            return Ok(TokenSource::new(path, self.manifest));
        };
        let key = std::fs::read_to_string(key_path)
            .map_err(|e| e.to_string())
            .and_then(|text| PublicKey::parse(&text).map_err(|e| e.to_string()))
            .map_err(|e| format!("{key_path}: {e}"))?;
        Ok(TokenSource::signed(path, key))
    }
}

/// Takes the value of one `--alert-label key=value` option and sets that
/// label in `labels`. The key is what comes before the first `=`.
///
/// A key or value that breaks the rules for a label, a key given twice, and
/// more labels than an alert carries are refused, so that the program does
/// not start. The message says which rule and does not repeat the value.
pub fn add_alert_label(labels: &mut AlertLabels, option: &str) -> Result<(), String> {
    let (key, value) = option
        .split_once('=')
        .ok_or("--alert-label needs key=value")?;
    labels.set(key, value).map_err(|error| {
        // A key that breaks the rules is not repeated either.
        if honeyhook_core::alert::label_key_fits(key) {
            format!("--alert-label {key}: {error}")
        } else {
            format!("--alert-label: {error}")
        }
    })
}

/// Parses the value of `--passes`: a comma-separated list of `json`,
/// `percent`, `base64` and `hex`, or `all`, or `exact`. The exact search is
/// always on.
pub fn parse_passes(list: &str) -> Result<Passes, String> {
    let mut passes = Passes::EXACT;
    for name in list.split(',').map(str::trim) {
        passes |= match name {
            "exact" => Passes::EXACT,
            "json" => Passes::JSON,
            "percent" => Passes::PERCENT,
            "base64" => Passes::BASE64,
            "hex" => Passes::HEX,
            "all" => Passes::ALL,
            _ => {
                return Err(format!(
                    "--passes: `{name}` is not a pass; the passes are exact, json, percent, base64, hex, and all"
                ));
            }
        };
    }
    Ok(passes)
}
