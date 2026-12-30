use std::time::{Duration, Instant};

#[derive(Debug)]
pub(super) struct UsageError(pub(super) String);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Transport {
    Tcp,
    Quic,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Dispatch {
    Help,
    Transport(Transport),
}

pub(super) fn escape_text(s: &str) -> String {
    tatami_ssh_cli::text::escape_bytes(s.as_bytes())
}

#[allow(dead_code)]
pub(super) fn escape_path(p: &std::path::Path) -> String {
    tatami_ssh_cli::text::escape_bytes(p.display().to_string().as_bytes())
}

pub(super) fn parse_transport(v: &str) -> Result<Transport, UsageError> {
    match v {
        "tcp" => Ok(Transport::Tcp),
        "quic" => Ok(Transport::Quic),
        _ => Err(UsageError(format!(
            "invalid --transport {v:?}; expected tcp or quic"
        ))),
    }
}

/// Scans command arguments using `value_options` (the union of value-taking
/// options across both transports for this subcommand) so values beginning
/// with `-` are consumed literally rather than misinterpreted as `--transport`
/// or `--help`/`-h`.
///
/// Standalone `--help`/`-h` is recognized before feature-gated parser dispatch
/// or file access. Transport validation (missing value, invalid transport,
/// conflicting repeats) stays strict; specific parsers validate all other
/// options.
pub(super) fn dispatch_transport(
    args: &[String],
    value_options: &[&str],
) -> Result<Dispatch, UsageError> {
    let mut selected: Option<Transport> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(Dispatch::Help),
            "--transport" => {
                let v = it
                    .next()
                    .ok_or_else(|| UsageError(String::from("--transport requires a value")))?;
                let t = parse_transport(v)?;
                if selected.is_some_and(|s| s != t) {
                    return Err(UsageError(String::from("conflicting --transport values")));
                }
                selected = Some(t);
            }
            opt if value_options.contains(&opt) => {
                // Consume the required value literally (including values like
                // `--transport` or `--help`); a missing value is reported by
                // the command-specific parser.
                let _ = it.next();
            }
            _ => {}
        }
    }
    Ok(Dispatch::Transport(selected.unwrap_or(Transport::Tcp)))
}

#[cfg(feature = "quic-diag")]
pub(super) fn parse_alpn(s: &str) -> Result<Vec<u8>, UsageError> {
    if s.is_empty() || s.len() > 255 {
        return Err(UsageError(format!(
            "--alpn value must be 1-255 bytes, got {} bytes",
            s.len()
        )));
    }
    Ok(s.as_bytes().to_vec())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DurationPolicy {
    Client,
    Server,
}

pub(super) fn parse_duration(s: &str, policy: DurationPolicy) -> Result<Duration, UsageError> {
    let bad = || {
        let example = if policy == DurationPolicy::Client {
            "2m"
        } else {
            "10m"
        };
        UsageError(format!(
            "invalid duration {s:?}; use forms like 5s, 500ms or {example}"
        ))
    };
    let (num, unit) = match s.find(|c: char| !c.is_ascii_digit() && c != '.') {
        Some(i) => s.split_at(i),
        None => (s, "s"),
    };
    let value: f64 = num.parse().map_err(|_| bad())?;
    let secs = match unit {
        "ms" => value / 1000.0,
        "s" => value,
        "m" => value * 60.0,
        "h" if policy == DurationPolicy::Server => value * 3600.0,
        _ => return Err(bad()),
    };
    let too_large = || UsageError(format!("duration {s:?} is unreasonably large"));
    if policy == DurationPolicy::Server && secs > 366.0 * 86_400.0 {
        return Err(too_large());
    }
    let duration = Duration::try_from_secs_f64(secs).map_err(|_| too_large())?;
    if duration.is_zero() {
        return Err(UsageError(format!(
            "duration {s:?} must be greater than zero"
        )));
    }
    if Instant::now().checked_add(duration).is_none() {
        return Err(too_large());
    }
    Ok(duration)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_extremes() {
        for policy in [DurationPolicy::Client, DurationPolicy::Server] {
            for input in [
                "0",
                "0.0000000001s",
                "0.0000001ms",
                "18446744073709551616s",
                &"9".repeat(400),
            ] {
                assert!(parse_duration(input, policy).is_err(), "{input}");
            }
            assert_eq!(
                parse_duration("0.000000001s", policy).unwrap(),
                Duration::from_nanos(1)
            );
        }
    }

    #[test]
    fn duration_must_fit_a_deadline() {
        let duration = Duration::from_secs(1 << 63);
        if Instant::now().checked_add(duration).is_none() {
            assert!(parse_duration("9223372036854775808s", DurationPolicy::Client).is_err());
        }
    }

    #[cfg(feature = "quic-diag")]
    #[test]
    fn alpn_limits_are_in_bytes() {
        assert!(parse_alpn("").is_err());
        assert_eq!(parse_alpn("x").unwrap(), b"x");
        assert_eq!(parse_alpn(&"x".repeat(255)).unwrap().len(), 255);
        assert!(parse_alpn(&"é".repeat(128)).is_err());
    }
}
