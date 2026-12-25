//! Stop signals by the names the API gives them and as the runtime takes them.

use crate::cri::v1;

const PREFIX: &str = "SIGNAL_";

/// The runtime's signal for a name such as `SIGTERM` or `SIGRTMIN+3`.
pub(crate) fn to_runtime(name: &str) -> Option<v1::Signal> {
    let name = name.replace('+', "PLUS").replace('-', "MINUS");
    v1::Signal::from_str_name(&format!("{PREFIX}{name}"))
}

/// The API's name of a signal the runtime reports, `None` where it tells of none.
pub(crate) fn from_runtime(signal: i32) -> Option<String> {
    let signal = v1::Signal::try_from(signal)
        .ok()
        .filter(|signal| *signal != v1::Signal::RuntimeDefault)?;
    let name = signal.as_str_name().strip_prefix(PREFIX)?;
    Some(name.replace("PLUS", "+").replace("MINUS", "-"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signals_have_the_names_of_the_api() {
        for (name, number) in [
            ("SIGABRT", 1),
            ("SIGTERM", 23),
            ("SIGUSR1", 29),
            ("SIGRTMIN", 35),
            ("SIGRTMIN+1", 36),
            ("SIGRTMIN+15", 50),
            ("SIGRTMAX-14", 51),
            ("SIGRTMAX-1", 64),
            ("SIGRTMAX", 65),
        ] {
            assert_eq!(to_runtime(name).map(i32::from), Some(number), "{name}");
            assert_eq!(from_runtime(number).as_deref(), Some(name));
        }
        for number in 1..=65 {
            let name = from_runtime(number).unwrap();
            assert_eq!(to_runtime(&name).map(i32::from), Some(number), "{name}");
        }
        assert_eq!(from_runtime(0), None);
        assert_eq!(from_runtime(66), None);
        assert_eq!(to_runtime("SIGNOPE"), None);
        assert_eq!(to_runtime(""), None);
    }
}
