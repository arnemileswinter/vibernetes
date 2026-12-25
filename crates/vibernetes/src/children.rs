//! Programs this process started, such as `nft` and `mount`, end with it: the unit stops
//! the process alone, and what it leaves behind would go on changing the machine.

use std::future::Future;
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, WaitOptions, kill_process, kill_process_group, waitpid};
use tokio::runtime::Runtime;
use tracing::warn;

/// How long killed programs may take to be gone. One can be in the middle of a
/// transaction in the kernel, which finishes first.
const LIMIT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(10);

/// Runs `role` on `runtime` to its end, then ends the runtime and every program that is
/// still running.
pub fn run<T>(runtime: Runtime, role: impl Future<Output = T>) -> T {
    let ended = runtime.block_on(role);
    // Threads that wait for a program would keep the runtime from ending.
    kill(&running());
    drop(runtime);
    end();
    ended
}

fn end() {
    let deadline = Instant::now() + LIMIT;
    loop {
        // Reaps what has ended; an error says that there are no children left.
        while let Ok(Some(_)) = waitpid(None, WaitOptions::NOHANG) {}
        let left = running();
        if left.is_empty() {
            return;
        }
        if Instant::now() >= deadline {
            warn!(
                count = left.len(),
                "programs this process started do not end"
            );
            return;
        }
        kill(&left);
        std::thread::sleep(POLL);
    }
}

struct Child {
    pid: Pid,
    /// Whether the process group is the child's own, so that what it started is in it.
    leads_group: bool,
}

/// Reads `/proc/<pid>/stat`: the parent and the process group.
fn parent_and_group(stat: &str) -> Option<(i32, i32)> {
    // The name before it is in parentheses and may hold any character.
    let (_, fields) = stat.rsplit_once(") ")?;
    let mut fields = fields.split(' ').skip(1);
    Some((fields.next()?.parse().ok()?, fields.next()?.parse().ok()?))
}

fn running() -> Vec<Child> {
    let own = std::process::id().cast_signed();
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    processes
        .filter_map(|process| {
            let process = process.ok()?;
            let raw: i32 = process.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read(process.path().join("stat")).ok()?;
            let (parent, group) = parent_and_group(&String::from_utf8_lossy(&stat))?;
            (parent == own).then_some(Child {
                pid: Pid::from_raw(raw)?,
                leads_group: group == raw,
            })
        })
        .collect()
}

fn kill(children: &[Child]) {
    for child in children {
        // One that has ended in the meantime is what was wanted.
        let _ = if child.leads_group {
            kill_process_group(child.pid, Signal::KILL)
        } else {
            kill_process(child.pid, Signal::KILL)
        };
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::Command;

    use super::*;

    #[test]
    fn programs_are_gone_when_the_role_has_ended() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let programs = run(runtime, async {
            let alone = Command::new("sleep").arg("600").spawn();
            let leading = Command::new("sleep").arg("600").process_group(0).spawn();
            [alone.unwrap(), leading.unwrap()]
        });
        for program in programs {
            let process = format!("/proc/{}", program.id());
            assert!(!Path::new(&process).exists(), "{process}");
        }
    }

    #[test]
    fn a_program_may_be_called_anything() {
        let stat = "7 (a) S 1 2 (b) S 41 42 42 0 -1 4194560";
        assert_eq!(parent_and_group(stat), Some((41, 42)));
        assert_eq!(parent_and_group("7 (sh"), None);
    }
}
