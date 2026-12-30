//! Shared UTC RFC 3339 millisecond timestamp formatting and parsing.

fn civil_from_unix_secs(secs: u64) -> (i64, u64, u64, u64, u64, u64) {
    let days = (secs / 86_400) as i64 + 719_468;
    let rem = secs % 86_400;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let doe = (days - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe as i64 + era * 400 + i64::from(month <= 2);
    (year, month, day, rem / 3_600, (rem % 3_600) / 60, rem % 60)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u64) -> u64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u64, day: u64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Format Unix seconds as compact UTC `YYYYMMDDTHHMMSSZ` (e.g. for backup filenames).
#[must_use]
pub fn format_utc_compact_secs(secs: u64) -> String {
    let (year, month, day, hour, min, sec) = civil_from_unix_secs(secs);
    format!("{year:04}{month:02}{day:02}T{hour:02}{min:02}{sec:02}Z")
}

/// Largest Unix millisecond timestamp representable as a 4-digit RFC 3339 year
/// (`"9999-12-31T23:59:59.999Z"`).
pub const MAX_RFC3339_UNIX_MS: u64 = 253_402_300_799_999;

/// Format Unix milliseconds as RFC 3339 UTC with millisecond precision and a `Z` suffix
/// (e.g. `"2026-12-30T15:44:00.123Z"`).
#[must_use]
pub fn format_utc_rfc3339_ms(unix_ms: u64) -> String {
    let (year, month, day, hour, min, sec) = civil_from_unix_secs(unix_ms / 1_000);
    let millis = unix_ms % 1_000;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

/// Format Unix milliseconds as canonical 4-digit-year RFC 3339 UTC, returning
/// `None` if `unix_ms` exceeds [`MAX_RFC3339_UNIX_MS`] (year > 9999).
#[must_use]
pub fn try_format_utc_rfc3339_ms(unix_ms: u64) -> Option<String> {
    (unix_ms <= MAX_RFC3339_UNIX_MS).then(|| format_utc_rfc3339_ms(unix_ms))
}

/// Format signed Unix milliseconds as RFC 3339 UTC with millisecond precision,
/// clamping negative timestamps to the Unix epoch (`"1970-01-01T00:00:00.000Z"`).
#[must_use]
pub fn format_utc_rfc3339_i64_ms(unix_ms: i64) -> String {
    format_utc_rfc3339_ms(u64::try_from(unix_ms).unwrap_or(0))
}

/// Format signed Unix milliseconds as canonical 4-digit-year RFC 3339 UTC,
/// returning `None` if negative or above [`MAX_RFC3339_UNIX_MS`].
#[must_use]
pub fn try_format_utc_rfc3339_i64_ms(unix_ms: i64) -> Option<String> {
    u64::try_from(unix_ms)
        .ok()
        .and_then(try_format_utc_rfc3339_ms)
}

/// Format an untrusted sender-claimed `u64` timestamp (Unix ms) as canonical
/// RFC 3339 UTC, returning `None` when zero (unset) or above
/// [`MAX_RFC3339_UNIX_MS`].
#[must_use]
pub fn try_format_sender_utc_rfc3339_ms(unix_ms: u64) -> Option<String> {
    if unix_ms == 0 {
        None
    } else {
        try_format_utc_rfc3339_ms(unix_ms)
    }
}

/// Format an untrusted sender-claimed `i64` timestamp (Unix ms) as canonical
/// RFC 3339 UTC, returning `None` when non-positive (unknown/negative) or above
/// [`MAX_RFC3339_UNIX_MS`].
#[must_use]
pub fn try_format_sender_utc_rfc3339_i64_ms(unix_ms: i64) -> Option<String> {
    if unix_ms <= 0 {
        None
    } else {
        try_format_utc_rfc3339_i64_ms(unix_ms)
    }
}

/// Parse a canonical `YYYY-MM-DDTHH:MM:SS.mmmZ` UTC string back to Unix milliseconds.
///
/// Accepts only exact 4-digit years (`1970`..=`9999`), 3 fractional millisecond
/// digits, and a trailing `Z`.
#[must_use]
pub fn parse_utc_rfc3339_ms(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 24
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'.'
        || b[23] != b'Z'
    {
        return None;
    }
    let parse_digits = |slice: &[u8]| -> Option<u64> {
        let mut val = 0u64;
        for &ch in slice {
            if !ch.is_ascii_digit() {
                return None;
            }
            val = val * 10 + u64::from(ch - b'0');
        }
        Some(val)
    };
    let year = i64::try_from(parse_digits(&b[0..4])?).ok()?;
    let month = parse_digits(&b[5..7])?;
    let day = parse_digits(&b[8..10])?;
    let hour = parse_digits(&b[11..13])?;
    let min = parse_digits(&b[14..16])?;
    let sec = parse_digits(&b[17..19])?;
    let millis = parse_digits(&b[20..23])?;

    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour >= 24
        || min >= 60
        || sec >= 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    let secs = u64::try_from(days)
        .ok()?
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + min * 60 + sec)?;
    secs.checked_mul(1_000)?.checked_add(millis)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors_match_independently_computed_unix_ms() {
        let vectors = [
            (0_u64, "1970-01-01T00:00:00.000Z"),
            (951_868_799_999_u64, "2000-02-29T23:59:59.999Z"),
            (1_798_645_440_123_u64, "2026-12-30T15:44:00.123Z"),
            (4_102_444_799_999_u64, "2099-12-31T23:59:59.999Z"),
        ];
        for (ms, expected) in vectors {
            let formatted = format_utc_rfc3339_ms(ms);
            assert_eq!(formatted, expected);
            assert_eq!(parse_utc_rfc3339_ms(&formatted), Some(ms));
        }
    }

    #[test]
    fn negative_i64_clamps_to_epoch() {
        assert_eq!(format_utc_rfc3339_i64_ms(-5), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_utc_rfc3339_i64_ms(1_798_645_440_123),
            "2026-12-30T15:44:00.123Z"
        );
    }

    #[test]
    fn compact_secs_matches_backup_format() {
        assert_eq!(format_utc_compact_secs(0), "19700101T000000Z");
        assert_eq!(format_utc_compact_secs(1_798_645_440), "20261230T154400Z");
    }

    #[test]
    fn round_trips_across_leap_and_non_leap_boundaries() {
        let samples = [
            0_u64,
            1,
            999,
            86_400_000,
            68_169_600_000,    // 1972-02-29T00:00:00.000Z
            951_782_400_000,   // 2000-02-29T00:00:00.000Z
            1_709_164_800_500, // 2024-02-29T00:00:00.500Z
            4_107_542_400_001, // 2100-03-01T00:00:00.001Z (2100 is not a leap year)
            1_798_645_440_000, // exact second (.000Z preserved)
        ];
        for ms in samples {
            let s = format_utc_rfc3339_ms(ms);
            assert_eq!(s.len(), 24, "{s}");
            assert!(s.ends_with('Z'), "{s}");
            assert_eq!(
                parse_utc_rfc3339_ms(&s),
                Some(ms),
                "round-trip failed for {s}"
            );
        }
    }

    #[test]
    fn parser_rejects_malformed_or_non_canonical_inputs() {
        assert_eq!(parse_utc_rfc3339_ms("2026-12-30T15:44:00Z"), None);
        assert_eq!(parse_utc_rfc3339_ms("2026-12-30T15:44:00.12Z"), None);
        assert_eq!(parse_utc_rfc3339_ms("2026-12-30T15:44:00.123+00:00"), None);
        assert_eq!(parse_utc_rfc3339_ms("2026-02-29T00:00:00.000Z"), None);
        assert_eq!(parse_utc_rfc3339_ms("1969-12-31T23:59:59.999Z"), None);
    }

    #[test]
    fn checked_formatters_bound_years_and_unknown_sender_times() {
        assert_eq!(
            try_format_utc_rfc3339_ms(MAX_RFC3339_UNIX_MS).as_deref(),
            Some("9999-12-31T23:59:59.999Z")
        );
        assert_eq!(
            parse_utc_rfc3339_ms("9999-12-31T23:59:59.999Z"),
            Some(MAX_RFC3339_UNIX_MS)
        );
        assert_eq!(try_format_utc_rfc3339_ms(MAX_RFC3339_UNIX_MS + 1), None);
        assert_eq!(try_format_utc_rfc3339_ms(u64::MAX), None);

        assert_eq!(
            try_format_utc_rfc3339_i64_ms(0).as_deref(),
            Some("1970-01-01T00:00:00.000Z")
        );
        assert_eq!(try_format_utc_rfc3339_i64_ms(-1), None);
        assert_eq!(try_format_utc_rfc3339_i64_ms(i64::MAX), None);

        assert_eq!(try_format_sender_utc_rfc3339_ms(0), None);
        assert_eq!(
            try_format_sender_utc_rfc3339_ms(1_798_645_440_123).as_deref(),
            Some("2026-12-30T15:44:00.123Z")
        );
        assert_eq!(
            try_format_sender_utc_rfc3339_ms(MAX_RFC3339_UNIX_MS + 1),
            None
        );

        assert_eq!(try_format_sender_utc_rfc3339_i64_ms(0), None);
        assert_eq!(try_format_sender_utc_rfc3339_i64_ms(-42), None);
        assert_eq!(
            try_format_sender_utc_rfc3339_i64_ms(1_798_645_440_123).as_deref(),
            Some("2026-12-30T15:44:00.123Z")
        );
        assert_eq!(try_format_sender_utc_rfc3339_i64_ms(i64::MAX), None);
    }
}
