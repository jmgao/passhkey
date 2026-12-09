pub const DEFAULT_TERMINAL_STR_MAX_CHARS: usize = 256;
pub const DEFAULT_LOG_STR_MAX_CHARS: usize = 256;

/// Returns `true` for control, BiDi, line/paragraph separator, zero-width/format, tag, and
/// non-ASCII whitespace/blank characters that can spoof or corrupt terminal output.
pub fn is_dangerous_terminal_char(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(
            c,
            '\u{0085}'
                | '\u{00A0}'
                | '\u{00AD}'
                | '\u{034F}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061C}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{115F}'..='\u{1160}'
                | '\u{1680}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{2000}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{2060}'..='\u{206F}'
                | '\u{2800}'
                | '\u{3000}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E007F}'
                | '\u{E0100}'..='\u{E01EF}'
        )
}

/// Replace dangerous terminal/Unicode characters with `U+FFFD` (never silently deleting them),
/// collapse consecutive ASCII spaces to a single space, and cap output at `max_chars` Unicode
/// scalar values (ending with `…` when truncated) to prevent escape injection and viewport
/// spoofing.
pub fn sanitize_terminal_str_limited(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(s.len().min(max_chars.saturating_mul(4)));
    let mut count = 0usize;
    let mut prev_space = false;
    let mut truncated = false;
    for c in s.chars() {
        let mapped = if c == ' ' {
            if prev_space {
                continue;
            }
            prev_space = true;
            ' '
        } else {
            prev_space = false;
            if is_dangerous_terminal_char(c) {
                '\u{FFFD}'
            } else {
                c
            }
        };
        if count == max_chars {
            truncated = true;
            break;
        }
        out.push(mapped);
        count += 1;
    }
    if truncated {
        out.pop();
        out.push('…');
    }
    out
}

/// Sanitize untrusted peer-provided display strings (phone name, key label, denial reasons,
/// errors) before printing or embedding as an `authorized_keys` comment, capped at
/// [`DEFAULT_TERMINAL_STR_MAX_CHARS`].
pub fn sanitize_terminal_str(s: &str) -> String {
    sanitize_terminal_str_limited(s, DEFAULT_TERMINAL_STR_MAX_CHARS)
}

/// Sanitize and bound untrusted peer-provided strings or error messages before logging.
pub fn sanitize_log_str(s: &str) -> String {
    sanitize_terminal_str_limited(s, DEFAULT_LOG_STR_MAX_CHARS)
}

/// Read up to `max_len` bytes from `reader` into a `Zeroizing<Vec<u8>>` without
/// leaving unzeroized copies behind during reallocation. Pre-allocates
/// `expected_len + 1` bytes so unchanged regular files complete in one allocation;
/// if the input grows concurrently, copies into a fresh `Zeroizing` buffer and
/// scrubs the old one on drop.
pub fn read_bounded_zeroizing(
    reader: &mut impl std::io::Read,
    expected_len: usize,
    max_len: usize,
) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
    use zeroize::Zeroizing;

    anyhow::ensure!(
        expected_len <= max_len,
        "input exceeds maximum size ({expected_len} > {max_len} bytes)"
    );
    let mut buf = Zeroizing::new(vec![0u8; expected_len.saturating_add(1)]);
    let mut len = 0usize;
    loop {
        if len == buf.len() {
            anyhow::ensure!(
                len <= max_len,
                "input exceeds maximum size ({max_len} bytes)"
            );
            let next_cap = buf.len().saturating_mul(2).min(max_len.saturating_add(1));
            let mut grown = Zeroizing::new(vec![0u8; next_cap]);
            grown[..len].copy_from_slice(&buf[..len]);
            buf = grown;
        }
        match reader.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::ensure!(
        len <= max_len,
        "input exceeds maximum size ({max_len} bytes)"
    );
    buf.truncate(len);
    Ok(buf)
}

/// Human-friendly duration serializer/deserializer supporting strings like `"500ms"`, `"10s"`,
/// `"30s"`, `"3m"`, `"1m30s"`, `"1h"`.
pub mod duration_serde {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn parse_duration_str(input: &str) -> Result<Duration, String> {
        let s = input.trim();
        if s.is_empty() {
            return Err("empty duration string".into());
        }
        let bytes = s.as_bytes();
        let mut idx = 0usize;
        let mut total_ms: u128 = 0;

        while idx < bytes.len() {
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            if idx >= bytes.len() {
                break;
            }
            let num_start = idx;
            while idx < bytes.len() && (bytes[idx].is_ascii_digit() || bytes[idx] == b'.') {
                idx += 1;
            }
            if idx == num_start {
                return Err(format!("expected number in duration '{s}'"));
            }
            let value: f64 = s[num_start..idx].parse().map_err(|_| {
                format!("invalid number '{}' in duration '{s}'", &s[num_start..idx])
            })?;
            if !value.is_finite() || value < 0.0 {
                return Err(format!("negative or non-finite duration '{s}'"));
            }

            let unit_start = idx;
            while idx < bytes.len() && bytes[idx].is_ascii_alphabetic() {
                idx += 1;
            }
            let unit = &s[unit_start..idx];
            let mult_ms: f64 = match unit {
                "ms" => 1.0,
                "s" | "sec" | "secs" => 1_000.0,
                "m" | "min" | "mins" => 60_000.0,
                "h" | "hr" | "hrs" => 3_600_000.0,
                "" => {
                    return Err(format!(
                        "missing duration unit in '{s}' (use ms, s, m, or h)"
                    ));
                }
                other => {
                    return Err(format!(
                        "unknown duration unit '{other}' in '{s}' (expected ms, s, m, or h)"
                    ));
                }
            };
            let part_ms = (value * mult_ms).round();
            if !part_ms.is_finite() || part_ms > (u64::MAX as f64) {
                return Err(format!("duration overflow in '{s}'"));
            }
            total_ms = total_ms.saturating_add(part_ms as u128);
        }

        if total_ms == 0 {
            return Err(format!("duration '{s}' must be greater than zero"));
        }
        let clamped = u64::try_from(total_ms).map_err(|_| format!("duration overflow in '{s}'"))?;
        Ok(Duration::from_millis(clamped))
    }

    pub fn format_duration(d: Duration) -> String {
        let total_ms = d.as_millis();
        if total_ms == 0 {
            return "0ms".into();
        }
        if !total_ms.is_multiple_of(1_000) {
            format!("{total_ms}ms")
        } else {
            format!("{}s", d.as_secs())
        }
    }

    pub fn serialize<S>(d: &Duration, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&format_duration(*d))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        parse_duration_str(&s).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DEFAULT_LOG_STR_MAX_CHARS, DEFAULT_TERMINAL_STR_MAX_CHARS, duration_serde,
        sanitize_log_str, sanitize_terminal_str, sanitize_terminal_str_limited,
    };
    use std::time::Duration;

    #[test]
    fn sanitize_replaces_controls_bidi_format_and_non_ascii_spaces() {
        let dangerous = [
            '\0',
            '\x07',
            '\t',
            '\n',
            '\r',
            '\x1b',
            '\x7f',
            '\u{0085}',
            '\u{009B}',
            '\u{061C}',
            '\u{200E}',
            '\u{200F}',
            '\u{202A}',
            '\u{202E}',
            '\u{2066}',
            '\u{2069}',
            '\u{2028}',
            '\u{2029}',
            '\u{200B}',
            '\u{200C}',
            '\u{200D}',
            '\u{2060}',
            '\u{2064}',
            '\u{FEFF}',
            '\u{00AD}',
            '\u{034F}',
            '\u{180E}',
            '\u{E0001}',
            '\u{E007F}',
            '\u{00A0}',
            '\u{1680}',
            '\u{2000}',
            '\u{200A}',
            '\u{202F}',
            '\u{205F}',
            '\u{3000}',
            '\u{2800}',
        ];
        for ch in dangerous {
            let input = format!("a{ch}b");
            let out = sanitize_terminal_str(&input);
            assert_eq!(
                out, "a\u{FFFD}b",
                "U+{:04X} must be replaced, not deleted",
                ch as u32
            );
        }
        assert_eq!(
            sanitize_terminal_str("bad\x1b[31m\nreason\u{202E}ok"),
            "bad\u{FFFD}[31m\u{FFFD}reason\u{FFFD}ok"
        );
    }

    #[test]
    fn sanitize_collapses_spaces_and_caps_length() {
        let padded = format!("victim{}fake prompt", " ".repeat(10_000));
        assert_eq!(
            sanitize_terminal_str_limited(&padded, 64),
            "victim fake prompt"
        );

        assert_eq!(sanitize_terminal_str_limited("hello", 5), "hello");
        assert_eq!(sanitize_terminal_str_limited("hello!", 5), "hell…");
        assert_eq!(sanitize_terminal_str_limited("ab", 1), "…");
        assert_eq!(sanitize_terminal_str_limited("ab", 0), "");
        assert_eq!(sanitize_terminal_str_limited("abcd   ", 5), "abcd ");

        let long = "x".repeat(1000);
        let term = sanitize_terminal_str(&long);
        assert_eq!(term.chars().count(), DEFAULT_TERMINAL_STR_MAX_CHARS);
        assert!(term.ends_with('…'));
        let logged = sanitize_log_str(&long);
        assert_eq!(logged.chars().count(), DEFAULT_LOG_STR_MAX_CHARS);
        assert!(logged.ends_with('…'));
    }

    #[test]
    fn parses_compound_and_fractional_durations_and_rejects_invalid() {
        assert_eq!(
            duration_serde::parse_duration_str("1m30s").unwrap(),
            Duration::from_secs(90)
        );
        assert_eq!(
            duration_serde::parse_duration_str("2.5s").unwrap(),
            Duration::from_millis(2500)
        );
        assert!(duration_serde::parse_duration_str("0s").is_err());
        assert!(duration_serde::parse_duration_str("30").is_err());
        assert!(duration_serde::parse_duration_str("10w").is_err());
    }

    #[test]
    fn read_bounded_zeroizing_handles_exact_grown_and_oversized_inputs() {
        let data = b"secret-key-material";
        let exact = super::read_bounded_zeroizing(&mut &data[..], data.len(), 64).unwrap();
        assert_eq!(exact.as_slice(), data);
        assert_eq!(exact.capacity(), data.len() + 1);

        let grown = super::read_bounded_zeroizing(&mut &data[..], 4, 64).unwrap();
        assert_eq!(grown.as_slice(), data);

        let at_limit = super::read_bounded_zeroizing(&mut &data[..], 0, data.len()).unwrap();
        assert_eq!(at_limit.as_slice(), data);

        assert!(super::read_bounded_zeroizing(&mut &data[..], 0, data.len() - 1).is_err());
        assert!(super::read_bounded_zeroizing(&mut &data[..], data.len(), data.len() - 1).is_err());
    }
}
