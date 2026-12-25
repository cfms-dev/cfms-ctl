//! UTC timestamp formatting and RFC 3339 parsing helpers backed by `time`.

use std::time::{SystemTime, UNIX_EPOCH};
use time::format_description::well_known::Rfc3339;
use time::{Date, Month, OffsetDateTime, Time, UtcOffset};

/// Return the current wall-clock Unix timestamp in seconds.
#[must_use]
pub fn now_unix_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// Return the current UTC timestamp formatted as RFC 3339 (`YYYY-MM-DDTHH:MM:SS[.fff...]Z`).
#[must_use]
pub fn now_rfc3339_utc() -> String {
    format_rfc3339_utc_auto_si(OffsetDateTime::now_utc())
}

/// Parse an RFC 3339 timestamp with explicit timezone offset (`Z` or `±HH:MM`).
pub fn parse_rfc3339(raw: &str) -> std::result::Result<OffsetDateTime, time::error::Parse> {
    OffsetDateTime::parse(raw, &Rfc3339)
}

/// Format an [`OffsetDateTime`] in UTC as compact RFC 3339 with SI fractional precision
/// (`0`, `3`, `6`, or `9` decimal digits, matching `chrono::SecondsFormat::AutoSi` with `Z`).
#[must_use]
pub fn format_rfc3339_utc_auto_si(dt: OffsetDateTime) -> String {
    let utc = dt.to_offset(UtcOffset::UTC);
    let year = utc.year();
    let month = u8::from(utc.month());
    let day = utc.day();
    let hour = utc.hour();
    let minute = utc.minute();
    let second = utc.second();
    let nanos = utc.nanosecond();

    if nanos == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else if nanos.is_multiple_of(1_000_000) {
        format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:03}Z",
            nanos / 1_000_000
        )
    } else if nanos.is_multiple_of(1_000) {
        format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:06}Z",
            nanos / 1_000
        )
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z")
    }
}

/// Format a finite Unix timestamp (seconds) as a compact UTC RFC 3339 string.
#[must_use]
pub fn format_unix_utc(unix_seconds: f64) -> String {
    if !unix_seconds.is_finite() {
        return unix_seconds.to_string();
    }
    let whole_secs = unix_seconds.floor();
    let frac_nanos = ((unix_seconds - whole_secs) * 1_000_000_000.0).round();
    let (secs_i64, nanos_u32) = if frac_nanos >= 1_000_000_000.0 {
        ((whole_secs as i64).saturating_add(1), 0)
    } else if frac_nanos <= 0.0 {
        (whole_secs as i64, 0)
    } else {
        (whole_secs as i64, frac_nanos as u32)
    };

    let total_nanos = i128::from(secs_i64) * 1_000_000_000 + i128::from(nanos_u32);
    OffsetDateTime::from_unix_timestamp_nanos(total_nanos)
        .map(format_rfc3339_utc_auto_si)
        .unwrap_or_else(|_| format!("{unix_seconds}"))
}

/// Format current UTC time as `YYYYMMDDTHHMMSS.ffffffZ` (for backup filename suffixes).
#[must_use]
pub fn now_compact_utc_micros() -> String {
    let utc = OffsetDateTime::now_utc();
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}.{:06}Z",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second(),
        utc.microsecond(),
    )
}

/// Format current UTC time as `YYYYMMDD-HHMMSS` (for default backup export filenames).
#[must_use]
pub fn now_compact_utc_filename() -> String {
    let utc = OffsetDateTime::now_utc();
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second(),
    )
}

/// Return true if `input` is a valid ISO 8601 date (`YYYY-MM-DD`) or naive datetime
/// (`YYYY-MM-DD[T| ]HH:MM:SS[.frac]`) without a timezone offset.
#[must_use]
pub fn looks_like_naive_iso8601(input: &str) -> bool {
    if !input.is_ascii() {
        return false;
    }
    let bytes = input.as_bytes();
    if bytes.len() < 10 {
        return false;
    }
    let Some(year) = parse_ascii_i32(&input[0..4]) else {
        return false;
    };
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let Some(month_num) = parse_ascii_u8(&input[5..7]) else {
        return false;
    };
    let Ok(month) = Month::try_from(month_num) else {
        return false;
    };
    let Some(day) = parse_ascii_u8(&input[8..10]) else {
        return false;
    };
    if Date::from_calendar_date(year, month, day).is_err() {
        return false;
    }
    if bytes.len() == 10 {
        return true;
    }
    if bytes.len() < 19 || !matches!(bytes[10], b'T' | b' ') {
        return false;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return false;
    }
    let Some(hour) = parse_ascii_u8(&input[11..13]) else {
        return false;
    };
    let Some(minute) = parse_ascii_u8(&input[14..16]) else {
        return false;
    };
    let Some(second) = parse_ascii_u8(&input[17..19]) else {
        return false;
    };
    let nanos = if bytes.len() == 19 {
        0u32
    } else if bytes[19] == b'.' && bytes.len() > 20 && bytes.len() <= 29 {
        let frac = &input[20..];
        if !frac.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let mut padded = [b'0'; 9];
        padded[..frac.len()].copy_from_slice(frac.as_bytes());
        std::str::from_utf8(&padded)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(u32::MAX)
    } else {
        return false;
    };

    Time::from_hms_nano(hour, minute, second, nanos).is_ok()
}

fn parse_ascii_u8(s: &str) -> Option<u8> {
    if s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse::<u8>().ok()
    } else {
        None
    }
}

fn parse_ascii_i32(s: &str) -> Option<i32> {
    if s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse::<i32>().ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_auto_si_matches_expected_precision() {
        let dt0 = parse_rfc3339("2026-01-02T03:04:05Z").unwrap();
        assert_eq!(format_rfc3339_utc_auto_si(dt0), "2026-01-02T03:04:05Z");

        let dt3 = parse_rfc3339("2026-01-02T03:04:05.12Z").unwrap();
        assert_eq!(format_rfc3339_utc_auto_si(dt3), "2026-01-02T03:04:05.120Z");

        let dt6 = parse_rfc3339("2026-01-02T03:04:05.1234Z").unwrap();
        assert_eq!(
            format_rfc3339_utc_auto_si(dt6),
            "2026-01-02T03:04:05.123400Z"
        );

        let dt9 = parse_rfc3339("2026-01-02T03:04:05.123456789+08:00").unwrap();
        assert_eq!(
            format_rfc3339_utc_auto_si(dt9),
            "2026-01-01T19:04:05.123456789Z"
        );
    }

    #[test]
    fn naive_iso8601_detection() {
        assert!(looks_like_naive_iso8601("2026-01-02"));
        assert!(looks_like_naive_iso8601("2026-01-02T03:04:05"));
        assert!(looks_like_naive_iso8601("2026-01-02 03:04:05.123456"));
        assert!(!looks_like_naive_iso8601("2026-01-02T03:04:05Z"));
        assert!(!looks_like_naive_iso8601("2026-13-40"));
        assert!(!looks_like_naive_iso8601("not-a-date"));
        // Multi-byte UTF-8 input >= 10 bytes must return false without panicking
        assert!(!looks_like_naive_iso8601("今天不是日期"));
    }
}
