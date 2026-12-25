//! Commands whose output nobody reads to the end.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::process::{Command, Stdio};

fn command(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vibernetes"));
    command.args(args).stdin(Stdio::null());
    command
}

fn closed() -> Stdio {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    writer.into()
}

#[test]
fn a_command_ends_well_when_its_reader_is_gone() {
    for args in [
        &["--help"][..],
        &["server", "--help"],
        &["version"],
        &["token", "generate", "--any-node"],
    ] {
        let ended = command(args).stdout(closed()).output().unwrap();
        let said = String::from_utf8_lossy(&ended.stderr);
        assert!(ended.status.success(), "{args:?}: {} {said}", ended.status);
        assert_eq!(said, "", "{args:?}");
    }
}

#[test]
fn a_mistake_keeps_its_code_when_nobody_reads_why() {
    let ended = command(&["nonsense"]).stderr(closed()).output().unwrap();
    assert_eq!(ended.status.code(), Some(2));
}
