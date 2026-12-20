//! Times as the pages show them: always UTC.

const DAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// The year, month and day of a day counted from 1970-01-01 (Howard Hinnant's `civil_from_days`).
fn civil(days: u64) -> (u64, usize, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, usize::try_from(month).unwrap_or(1), day)
}

fn month(number: usize) -> &'static str {
    MONTHS.get(number.wrapping_sub(1)).copied().unwrap_or("")
}

/// `HH:MM`.
pub(crate) fn hm(time: u64) -> String {
    format!("{:02}:{:02}", time / 3600 % 24, time / 60 % 60)
}

/// `16 Dec`, with the year when it is not this one.
pub(crate) fn day(time: u64, now: u64) -> String {
    let (year, m, d) = civil(time / 86_400);
    let short = month(m).get(..3).unwrap_or("");
    if year == civil(now / 86_400).0 {
        format!("{d} {short}")
    } else {
        format!("{d} {short} {year}")
    }
}

/// When something happened: `now`, `today 14:02`, `yesterday 17:40`, `3 days ago` or a date.
pub(crate) fn when(time: u64, now: u64) -> String {
    let days = (now / 86_400).saturating_sub(time / 86_400);
    if now.saturating_sub(time) < 120 {
        "now".to_owned()
    } else if days == 0 {
        format!("today {}", hm(time))
    } else if days == 1 {
        format!("yesterday {}", hm(time))
    } else if days < 7 {
        format!("{days} days ago")
    } else {
        day(time, now)
    }
}

/// `Friday 18 December · 14:38 UTC`.
pub(crate) fn long(time: u64) -> String {
    let days = time / 86_400;
    let (_, m, d) = civil(days);
    let weekday = usize::try_from((days + 4) % 7).unwrap_or(0);
    format!(
        "{} {d} {} · {} UTC",
        DAYS.get(weekday).copied().unwrap_or(""),
        month(m),
        hm(time)
    )
}

#[cfg(test)]
mod tests {
    use super::{day, hm, long, when};

    #[test]
    fn times_are_said_in_utc() {
        // 2026-12-18 14:38:00 UTC, a Friday.
        let now = 1_797_604_680;
        assert_eq!(long(now), "Friday 18 December · 14:38 UTC");
        assert_eq!(hm(0), "00:00");
        assert_eq!(day(0, now), "1 Jan 1970");
        // Leap day.
        assert_eq!(day(1_709_164_800, 1_709_164_800), "29 Feb");
        assert_eq!(when(now - 60, now), "now");
        assert_eq!(when(now - 600, now), "today 14:28");
        assert_eq!(when(now - 86_400, now), "yesterday 14:38");
        assert_eq!(when(now - 3 * 86_400, now), "3 days ago");
        assert_eq!(when(now - 30 * 86_400, now), "18 Nov");
    }
}
