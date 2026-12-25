//! How many files the process may have open. The soft limit is low by default for the sake
//! of programs that use `select`; one that does not raises it itself, and gives the
//! programs it starts the limit it was started with.

use std::sync::OnceLock;

use rustix::process::{Pid, Resource, Rlimit, getrlimit, prlimit, setrlimit};

/// What the process was started with, once it has another limit.
static ORIGINAL: OnceLock<Rlimit> = OnceLock::new();

/// Raises the soft limit to the hard one. A limit that is then still below `needed` is
/// reported and lived with.
pub fn raise(needed: u64) {
    let original = getrlimit(Resource::Nofile);
    let raised = Rlimit {
        current: original.maximum,
        ..original
    };
    let mut refused = None;
    if raised != original {
        match setrlimit(Resource::Nofile, raised) {
            Ok(()) => {
                let _ = ORIGINAL.set(original);
            }
            Err(error) => refused = Some(error),
        }
    }
    let limit = getrlimit(Resource::Nofile).current;
    if let Some(limit) = limit.filter(|limit| *limit < needed) {
        tracing::warn!(
            limit,
            needed,
            refused = refused.map(tracing::field::display),
            "too few files may be open for all connections; set LimitNOFILE in the unit"
        );
    }
}

/// Gives a program that has just been started the limit this process was started with. The
/// program has the raised one for the moment before: setting it earlier takes code between
/// `fork` and `exec`, which is `unsafe`. No program gets an open file of this process, so
/// none has a descriptor above the lower limit.
pub fn give_back(program: impl Into<Option<u32>>) {
    let pid = program
        .into()
        .and_then(|id| Pid::from_raw(id.cast_signed()));
    if let (Some(pid), Some(original)) = (pid, ORIGINAL.get())
        && let Err(error) = prlimit(Some(pid), Resource::Nofile, *original)
    {
        // It may have ended, and works with the raised limit too.
        tracing::debug!(%error, "a program keeps the raised limit of open files");
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use super::*;

    #[test]
    fn the_limit_is_raised_for_this_process_and_not_for_the_programs_it_starts() {
        let hard = getrlimit(Resource::Nofile).maximum;
        // Only just below the hard limit: other tests may run in this process.
        let soft = hard.unwrap_or(1 << 20) - 1;
        let original = Rlimit {
            current: Some(soft),
            maximum: hard,
        };
        setrlimit(Resource::Nofile, original).unwrap();
        // More than any limit, which is no reason to fail.
        raise(u64::MAX);
        assert_eq!(getrlimit(Resource::Nofile).current, hard);

        let mut program = Command::new("sh")
            .args(["-c", "read go; ulimit -S -n; ulimit -H -n"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        give_back(program.id());
        program.stdin.take().unwrap().write_all(b"go\n").unwrap();
        let said = program.wait_with_output().unwrap().stdout;
        let hard = hard.map_or_else(|| "unlimited".to_owned(), |hard| hard.to_string());
        assert_eq!(
            String::from_utf8(said).unwrap(),
            format!("{soft}\n{hard}\n")
        );
    }
}
