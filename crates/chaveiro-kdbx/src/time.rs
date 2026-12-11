// SPDX-License-Identifier: GPL-3.0-or-later

//! The two timestamp spellings of a KDBX document, as seconds since the Unix epoch.
//!
//! KDBX 4 writes the base64 of a little-endian `i64` count of seconds since
//! 0001-01-01T00:00:00Z. KDBX 3 writes ISO 8601 (`2024-05-06T07:08:09Z`); both are accepted
//! in either version, as KeePassXC does.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_PAD_INDIFFERENT;

/// Seconds from 0001-01-01 to 1970-01-01.
const EPOCH_OFFSET_SECONDS: i64 = 62_135_596_800;

/// Seconds since the Unix epoch for `text`, or `None` if it is neither spelling.
pub(crate) fn parse_time(text: &str) -> Option<i64> {
    let text = text.trim();
    if text.contains('T') {
        parse_iso(text)
    } else {
        let mut raw = [0u8; 12];
        let length = STANDARD_PAD_INDIFFERENT.decode_slice(text.as_bytes(), &mut raw).ok()?;
        let seconds = i64::from_le_bytes(<[u8; 8]>::try_from(raw.get(..length)?).ok()?);
        seconds.checked_sub(EPOCH_OFFSET_SECONDS)
    }
}

/// `YYYY-MM-DDThh:mm:ss`, an optional fraction and an optional `Z`.
fn parse_iso(text: &str) -> Option<i64> {
    let text = text.strip_suffix('Z').unwrap_or(text);
    let (date, time) = text.split_once('T')?;
    let mut date_parts = date.splitn(3, '-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: i64 = date_parts.next()?.parse().ok()?;
    let day: i64 = date_parts.next()?.parse().ok()?;
    let time = time.split_once('.').map_or(time, |(whole, _fraction)| whole);
    let mut time_parts = time.splitn(3, ':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let second: i64 = time_parts.next()?.parse().ok()?;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=days_in_month).contains(&day) || hour > 23 || minute > 59 || second > 60 || year < 1 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    days.checked_mul(86_400)?.checked_add(hour * 3600 + minute * 60 + second)
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Days from 1970-01-01 to the given proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The KDBX 4 spelling of `unix` seconds. Tests only.
#[cfg(test)]
pub(crate) fn format_binary(unix: i64) -> String {
    base64::engine::general_purpose::STANDARD.encode((unix + EPOCH_OFFSET_SECONDS).to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_times_convert_to_unix_seconds() {
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_time("2000-03-01T00:00:00Z"), Some(951_868_800));
        assert_eq!(parse_time("2024-02-29T12:34:56Z"), Some(1_709_210_096));
        assert_eq!(parse_time("1969-12-31T23:59:59Z"), Some(-1));
        assert_eq!(parse_time("2021-06-07T08:09:10.987Z"), parse_time("2021-06-07T08:09:10Z"));
        assert_eq!(parse_time(" 2021-06-07T08:09:10 "), parse_time("2021-06-07T08:09:10Z"));
    }

    #[test]
    fn binary_times_count_from_year_one() {
        // 63_082_281_600 seconds from 0001-01-01 is 1970-01-01 + 946_684_800 s: 2000-01-01.
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(63_082_281_600i64.to_le_bytes());
        assert_eq!(parse_time(&encoded), Some(946_684_800));
        assert_eq!(parse_time(&format_binary(1_709_210_096)), Some(1_709_210_096));
        assert_eq!(parse_time(&format_binary(-5)), Some(-5));
    }

    #[test]
    fn invalid_times_are_none() {
        for bad in [
            "",
            "now",
            "2024-13-01T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2024-04-31T00:00:00Z",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:60:00Z",
            "2024-01-01T00:00Z",
            "0000-01-01T00:00:00Z",
            "AAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAA",
            "2024-01-01T00:00:xxZ",
        ] {
            assert_eq!(parse_time(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn leap_years_follow_the_gregorian_rule() {
        assert!(is_leap(2000) && is_leap(2024) && !is_leap(1900) && !is_leap(2023));
        assert!(parse_time("2000-02-29T00:00:00Z").is_some());
        assert!(parse_time("1900-02-29T00:00:00Z").is_none());
    }
}
