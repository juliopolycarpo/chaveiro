// SPDX-License-Identifier: GPL-3.0-or-later

//! Durations as written in the configuration: `30s`, `15m`, `8h`, `90d`.

use std::fmt;
use std::time::Duration;

/// Parses a duration made of one or more `<number><unit>` parts, such as `90s` or `1h30m`.
///
/// Units are `s`, `m`, `h` and `d`. The error names what was expected and what was found.
pub fn parse_duration(text: &str) -> Result<Duration, String> {
    let invalid =
        || format!("expected a duration such as 30s, 15m, 8h or 1h30m | received: {text:?}");
    if text.is_empty() {
        return Err(invalid());
    }
    let mut total_seconds: u64 = 0;
    let mut digits = String::new();
    for character in text.chars() {
        if character.is_ascii_digit() {
            digits.push(character);
            continue;
        }
        let unit_seconds: u64 = match character {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            _ => return Err(invalid()),
        };
        // A unit with no number before it, as in "h" or "1hm".
        let amount: u64 = digits.parse().map_err(|_| invalid())?;
        digits.clear();
        total_seconds = amount
            .checked_mul(unit_seconds)
            .and_then(|part| total_seconds.checked_add(part))
            .ok_or_else(invalid)?;
    }
    // Trailing digits with no unit, as in "90".
    if !digits.is_empty() {
        return Err(invalid());
    }
    Ok(Duration::from_secs(total_seconds))
}

/// Formats a duration the way [`parse_duration`] reads it, using the largest units that
/// divide it: `8h`, `1h30m`, `45s`.
#[must_use]
pub fn format_duration(duration: Duration) -> String {
    struct Parts(u64);
    impl fmt::Display for Parts {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let mut remaining = self.0;
            if remaining == 0 {
                return f.write_str("0s");
            }
            for (unit_seconds, unit) in [(86_400, 'd'), (3600, 'h'), (60, 'm'), (1, 's')] {
                let amount = remaining / unit_seconds;
                if amount > 0 {
                    write!(f, "{amount}{unit}")?;
                    remaining %= unit_seconds;
                }
            }
            Ok(())
        }
    }
    Parts(duration.as_secs()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_and_compound_durations() {
        assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_duration("8h").unwrap(), Duration::from_secs(28_800));
        assert_eq!(parse_duration("90d").unwrap(), Duration::from_secs(7_776_000));
        assert_eq!(parse_duration("1h30m").unwrap(), Duration::from_secs(5400));
        assert_eq!(parse_duration("0s").unwrap(), Duration::ZERO);
    }

    #[test]
    fn rejects_malformed_durations_and_names_the_input() {
        for text in ["", "90", "h", "1hm", "8 h", "-1h", "1.5h", "8H", "1w"] {
            let error = parse_duration(text).unwrap_err();
            assert_eq!(
                error,
                format!("expected a duration such as 30s, 15m, 8h or 1h30m | received: {text:?}")
            );
        }
    }

    #[test]
    fn rejects_overflow_instead_of_wrapping() {
        assert!(parse_duration("99999999999999999999d").is_err());
        assert!(parse_duration("213503982334602d").is_err());
    }

    #[test]
    fn formats_with_the_largest_units() {
        assert_eq!(format_duration(Duration::from_secs(28_800)), "8h");
        assert_eq!(format_duration(Duration::from_secs(5400)), "1h30m");
        assert_eq!(format_duration(Duration::from_secs(45)), "45s");
        assert_eq!(format_duration(Duration::from_secs(90_061)), "1d1h1m1s");
        assert_eq!(format_duration(Duration::ZERO), "0s");
    }

    #[test]
    fn format_and_parse_round_trip() {
        for seconds in [1, 59, 60, 3599, 3600, 86_399, 86_400, 123_456] {
            let duration = Duration::from_secs(seconds);
            assert_eq!(parse_duration(&format_duration(duration)).unwrap(), duration);
        }
    }
}
