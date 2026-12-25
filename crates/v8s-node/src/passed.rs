//! Files the service manager opened for this process when it started it, for what the
//! process may use but not open itself.

use std::os::fd::OwnedFd;
use std::process::Command;

use rustix::io::FdFlags;

/// How a process is told of the files passed to it.
const VARIABLES: [&str; 4] = [
    "LISTEN_PID",
    "LISTEN_PIDFDID",
    "LISTEN_FDS",
    "LISTEN_FDNAMES",
];

/// Takes the file that was passed under `name`; the other ones are closed. To be called
/// once, before the process starts another: the files are open in every program started
/// before that.
#[must_use]
pub fn passed_file(name: &str) -> Option<OwnedFd> {
    let files = sd_listen_fds::get()
        .inspect_err(|error| tracing::warn!(%error, "no file is taken from the service manager"))
        .ok()?;
    let (_, file) = files
        .into_iter()
        .find(|(passed, _)| passed.as_deref() == Some(name))?;
    let file = file.into_std();
    if let Err(error) = rustix::io::fcntl_setfd(&file, FdFlags::CLOEXEC) {
        tracing::warn!(%error, name, "a file of the service manager is not used");
        return None;
    }
    Some(file)
}

/// Keeps from a program that files were passed to the process that starts it.
pub(crate) fn hide_from(command: &mut Command) {
    for variable in VARIABLES {
        command.env_remove(variable);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AS_CHILD: &str = "V8S_NODE_TEST_PASSED_FILE";
    const TEST: &str = "passed::tests::a_file_is_taken_by_its_name_and_not_inherited";

    /// Runs again as a process of its own with two files passed to it.
    #[test]
    fn a_file_is_taken_by_its_name_and_not_inherited() {
        if std::env::var_os(AS_CHILD).is_some() {
            let file = passed_file("wanted").unwrap();
            let mut byte = [1];
            assert_eq!(rustix::io::read(&file, &mut byte).unwrap(), 1);
            assert_eq!(byte, [0]);
            let flags = rustix::io::fcntl_getfd(&file).unwrap();
            assert!(flags.contains(FdFlags::CLOEXEC));
            return;
        }
        // The shell becomes the test, so that its process id is the test's.
        let script = "LISTEN_PID=$$ LISTEN_FDS=2 LISTEN_FDNAMES=other:wanted \
                      exec \"$0\" --exact \"$1\" 3</dev/null 4</dev/zero";
        let output = Command::new("sh")
            .args(["-c", script])
            .arg(std::env::current_exe().unwrap())
            .arg(TEST)
            .env(AS_CHILD, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{said}");
        assert!(said.contains("1 passed"), "{said}");
    }

    #[test]
    fn a_program_is_not_told_of_passed_files() {
        let mut command = Command::new("true");
        hide_from(&mut command);
        let removed: Vec<_> = command.get_envs().collect();
        assert_eq!(removed.len(), VARIABLES.len());
        assert!(removed.iter().all(|(_, value)| value.is_none()));
    }
}
