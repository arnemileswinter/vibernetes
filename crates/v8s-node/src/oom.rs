//! Watches the kernel log for processes killed because the whole node ran out of memory
//! and tells of each with an event on the node.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{Mode, OFlags};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use crate::events::{EventRecorder, WARNING, node_reference};

const KERNEL_LOG: &str = "/dev/kmsg";
/// The kernel writes no longer record than this.
const RECORD_BYTES: usize = 8192;

/// A process the kernel killed for want of memory.
#[derive(Debug, Default, PartialEq, Eq)]
struct Kill {
    /// The cgroup whose limit was reached; none when the node itself was out of memory.
    limited: Option<String>,
    pid: u32,
    process: String,
}

impl Kill {
    fn is_of_system(&self) -> bool {
        self.limited.as_deref().is_none_or(|cgroup| cgroup == "/")
    }

    fn message(&self) -> String {
        if self.process.is_empty() || self.pid == 0 {
            return "System OOM encountered".to_owned();
        }
        format!(
            "System OOM encountered, victim process: {}, pid: {}",
            self.process, self.pid
        )
    }
}

/// Puts together what the kernel says of one kill over several lines.
#[derive(Default)]
struct Parser {
    current: Option<Kill>,
}

impl Parser {
    /// Takes the next record of the kernel log and returns the kill it completes.
    fn record(&mut self, record: &str) -> Option<Kill> {
        // `priority,sequence,time,flags;text`, then lines of further properties.
        let line = record.split_once(';')?.1.lines().next()?;
        let Some(kill) = &mut self.current else {
            if line.contains("invoked oom-killer:") {
                self.current = Some(Kill::default());
            }
            return None;
        };
        if let Some(limited) = of_cgroup_limit(line) {
            self.current = None;
            return Some(limited);
        }
        // How kernels before 5.0 name the cgroup.
        if let Some((_, limit)) = line.split_once(" killed as a result of limit of ")
            && line.contains("Task in ")
        {
            kill.limited = Some(limit.to_owned());
        }
        let (pid, process) = killed_process(line)?;
        let kill = self.current.take()?;
        Some(Kill {
            pid,
            process: process.to_owned(),
            ..kill
        })
    }
}

/// The kill described by `oom-kill:constraint=…,oom_memcg=…,task_memcg=…,task=…,pid=…,uid=…`.
/// The line has no `oom_memcg` when no limit of a cgroup was behind it.
fn of_cgroup_limit(line: &str) -> Option<Kill> {
    let (_, fields) = line.split_once("oom-kill:constraint=")?;
    let (rest, _) = fields.rsplit_once(",uid=")?;
    let (rest, pid) = rest.rsplit_once(",pid=")?;
    let (rest, process) = rest.rsplit_once(",task=")?;
    let (rest, _) = rest.rsplit_once(",task_memcg=")?;
    let (_, limited) = rest.rsplit_once(",oom_memcg=")?;
    Some(Kill {
        limited: Some(limited.to_owned()),
        pid: pid.parse().ok()?,
        process: process.to_owned(),
    })
}

/// Pid and name from `Killed process 123 (name) total-vm:…`.
fn killed_process(line: &str) -> Option<(u32, &str)> {
    let (_, killed) = line.split_once("Killed process ")?;
    let (pid, rest) = killed.split_once(" (")?;
    let (process, _) = rest.rsplit_once(')')?;
    Some((pid.parse().ok()?, process))
}

fn open() -> io::Result<OwnedFd> {
    Ok(rustix::fs::open(
        KERNEL_LOG,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

fn set_non_blocking(log: &OwnedFd) -> io::Result<()> {
    let flags = rustix::fs::fcntl_getfl(log)?;
    Ok(rustix::fs::fcntl_setfl(log, flags | OFlags::NONBLOCK)?)
}

/// Sends an event for every system OOM in the kernel log, those since the node booted
/// included: one may have been what stopped the agent.
async fn follow(log: BorrowedFd<'_>, events: &EventRecorder, node_name: &str) -> io::Result<()> {
    #[expect(
        deprecated,
        reason = "a borrowed descriptor stays open for as long as it is borrowed, which is all the unsafe replacement asks for"
    )]
    let log = AsyncFd::with_interest(log, Interest::READABLE)?;
    let mut buffer = vec![0; RECORD_BYTES];
    let mut parser = Parser::default();
    loop {
        // Every read returns one record.
        let read = log
            .async_io(Interest::READABLE, |log| {
                Ok(rustix::io::read(log, &mut buffer[..])?)
            })
            .await;
        let length = match read {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(length) => length,
            // Records were overwritten before they were read; the next read goes on
            // with the oldest there is.
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => continue,
            Err(error) => return Err(error),
        };
        let record = String::from_utf8_lossy(&buffer[..length]);
        if let Some(kill) = parser.record(&record)
            && kill.is_of_system()
        {
            tracing::warn!(pid = kill.pid, process = %kill.process, "system OOM");
            events.record(
                &node_reference(node_name),
                WARNING,
                "SystemOOM",
                kill.message(),
            );
        }
    }
}

async fn watch(
    passed: Option<&OwnedFd>,
    events: &EventRecorder,
    node_name: &str,
) -> io::Result<()> {
    // The kernel checks the right to read its log when the device is opened, not when it
    // is read.
    if let Some(log) = passed {
        set_non_blocking(log)?;
        return follow(log.as_fd(), events, node_name).await;
    }
    let log = open()?;
    follow(log.as_fd(), events, node_name).await
}

/// Watches the kernel log: `passed` if there is one, else the one it opens itself.
pub(crate) async fn run(passed: Option<&OwnedFd>, events: &EventRecorder, node_name: &str) {
    if let Err(error) = watch(passed, events, node_name).await {
        tracing::error!(%error, "the kernel log cannot be read; system OOMs go unreported");
    }
    // Reading again from the start would tell of the same kills once more.
    std::future::pending::<()>().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kills(lines: &[&str]) -> Vec<Kill> {
        let mut parser = Parser::default();
        let mut sequence = 0;
        lines
            .iter()
            .filter_map(|line| {
                sequence += 1;
                parser.record(&format!("4,{sequence},5141900,-;{line}\n SUBSYSTEM=x\n"))
            })
            .collect()
    }

    #[test]
    fn a_kill_on_a_full_node_is_a_system_oom() {
        let found = kills(&[
            "eth0: link up",
            "Out of memory: Killed process 1 (stale) total-vm:1kB",
            "stress invoked oom-killer: gfp_mask=0x140dca, order=0, oom_score_adj=0",
            "Mem-Info:",
            "oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),cpuset=/,mems_allowed=0,global_oom,task_memcg=/kubepods/pod1/c,task=stress (x),pid=4711,uid=0",
            "Out of memory: Killed process 4711 (stress (x)) total-vm:8kB, anon-rss:4kB, UID:0 oom_score_adj:1000",
            "oom_reaper: reaped process 4711 (stress (x)), now anon-rss:0kB",
        ]);
        assert_eq!(
            found,
            [Kill {
                limited: None,
                pid: 4711,
                process: "stress (x)".to_owned(),
            }]
        );
        assert!(found[0].is_of_system());
        assert_eq!(
            found[0].message(),
            "System OOM encountered, victim process: stress (x), pid: 4711"
        );
    }

    #[test]
    fn a_kill_at_the_limit_of_a_cgroup_is_not() {
        let found = kills(&[
            "stress invoked oom-killer: gfp_mask=0xcc0, order=0, oom_score_adj=0",
            "oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=c,mems_allowed=0,oom_memcg=/kubepods/pod1,task_memcg=/kubepods/pod1/c,task=stress,pid=12,uid=0",
            "Memory cgroup out of memory: Killed process 12 (stress) total-vm:8kB",
            "worker invoked oom-killer: gfp_mask=0xd0, order=0, oom_score_adj=0",
            "Task in /kubepods/pod2/c killed as a result of limit of /kubepods/pod2",
            "Killed process 13 (worker) total-vm:8kB",
        ]);
        let limits: Vec<_> = found
            .iter()
            .map(|kill| (kill.limited.as_deref(), kill.pid, kill.is_of_system()))
            .collect();
        assert_eq!(
            limits,
            [
                (Some("/kubepods/pod1"), 12, false),
                (Some("/kubepods/pod2"), 13, false),
            ]
        );
    }

    #[test]
    fn an_unknown_victim_is_left_out_of_the_message() {
        assert_eq!(Kill::default().message(), "System OOM encountered");
    }
}
