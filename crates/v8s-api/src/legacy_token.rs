//! How the use of service account tokens kept in Secrets is tracked: labels on the Secret,
//! and a ConfigMap that says since when.

use crate::time::Time;

/// The day the token was last presented.
pub const LAST_USED_LABEL: &str = "kubernetes.io/legacy-token-last-used";
/// The day from which on the token is refused.
pub const INVALID_SINCE_LABEL: &str = "kubernetes.io/legacy-token-invalid-since";
pub const TRACKING_NAMESPACE: &str = "kube-system";
pub const TRACKING_CONFIG_MAP: &str = "kube-apiserver-legacy-service-account-token-tracking";
/// The key of the ConfigMap that holds the day tracking began.
pub const TRACKING_SINCE_KEY: &str = "since";

/// The UTC day of `time`, as `2006-01-02`. Days in this form sort by time.
#[must_use]
pub fn day(time: Time) -> String {
    let mut day = time.to_string();
    day.truncate("2006-01-02".len());
    day
}

/// The start of a day written as `2006-01-02`; `None` for any other text.
#[must_use]
pub fn start_of(day: &str) -> Option<Time> {
    (day.len() == "2006-01-02".len())
        .then(|| format!("{day}T00:00:00Z").parse().ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_are_written_and_read() {
        let time = Time::from_unix(1_700_000_000);
        assert_eq!(day(time), "2023-11-14");
        assert_eq!(start_of("2023-11-14"), Some(Time::from_unix(1_699_920_000)));
        for text in [
            "",
            "today",
            "2023-11-1",
            "2023-1-014",
            "2023-02-30",
            "14-11-2023",
        ] {
            assert_eq!(start_of(text), None, "{text}");
        }
    }
}
