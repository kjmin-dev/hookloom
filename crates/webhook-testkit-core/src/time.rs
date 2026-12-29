//! ISO 8601 timestamps, as the providers write them.

pub const KST_OFFSET_SEC: i64 = 9 * 3_600;

/// `2025-12-01T11:53:20Z`
pub fn iso8601(ts: i64) -> String {
    format!("{}Z", local(ts))
}

/// `2025-12-01T11:53:20.000Z`
pub fn iso8601_ms(ts: i64) -> String {
    format!("{}.000Z", local(ts))
}

/// `2025-12-01T20:53:20+09:00`, the same instant in Korean time.
pub fn iso8601_kst(ts: i64) -> String {
    format!("{}+09:00", local(ts + KST_OFFSET_SEC))
}

/// Date and time without an offset.
pub fn local(ts: i64) -> String {
    // Civil-from-days (Howard Hinnant), UTC.
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
        secs / 3_600,
        secs % 3_600 / 60,
        secs % 60
    )
}

/// Unix time of `2024-09-05T12:19:21+09:00`. Fractions of a second are cut off, and a time without
/// an offset is Korean, as Toss Payments documents.
pub fn parse_iso8601(text: &str) -> Option<i64> {
    let number = |range: std::ops::Range<usize>| {
        let digits = text.get(range)?;
        digits
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| digits.parse::<i64>().ok())?
    };
    let separators = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if !separators
        .iter()
        .all(|(at, expected)| text.as_bytes().get(*at) == Some(expected))
    {
        return None;
    }
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let rest = text.get(19..)?;
    let rest = rest.strip_prefix('.').map_or(rest, |fraction| {
        fraction.trim_start_matches(|c: char| c.is_ascii_digit())
    });
    let offset = match (rest, rest.as_bytes().first()) {
        ("", _) => KST_OFFSET_SEC,
        ("Z", _) => 0,
        (_, Some(sign @ (b'+' | b'-'))) if rest.len() == 6 && rest.as_bytes()[3] == b':' => {
            let at = text.len() - 6;
            let seconds = number(at + 1..at + 3)? * 3_600 + number(at + 4..at + 6)? * 60;
            if *sign == b'-' { -seconds } else { seconds }
        }
        _ => return None,
    };
    // Days-from-civil, the inverse of the above.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second - offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_and_korean_time() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(1_764_590_000), "2025-12-01T11:53:20Z");
        assert_eq!(iso8601(951_825_600), "2000-02-29T12:00:00Z");
        assert_eq!(iso8601_kst(1_764_590_000), "2025-12-01T20:53:20+09:00");
    }

    #[test]
    fn parses_what_it_formats_and_the_documented_variants() {
        for ts in [0, 951_825_600, 1_764_590_000, 1_798_761_599] {
            assert_eq!(parse_iso8601(&iso8601(ts)), Some(ts));
            assert_eq!(parse_iso8601(&iso8601_kst(ts)), Some(ts));
        }
        let documented = parse_iso8601("2024-09-05T12:19:21+09:00");
        assert_eq!(documented, Some(1_725_506_361));
        for same in [
            "2024-09-05T12:19:21",
            "2024-09-05T12:19:21.123456",
            "2024-09-05T03:19:21Z",
            "2024-09-04T22:19:21-05:00",
        ] {
            assert_eq!(parse_iso8601(same), documented, "{same}");
        }
        for bad in [
            "",
            "1725506361",
            "2024-09-05",
            "2024-13-05T12:19:21Z",
            "2024-09-05T12:19:21+9",
            "2024-09-05T12:19:21é",
        ] {
            assert_eq!(parse_iso8601(bad), None, "{bad}");
        }
    }
}
