//! Hands transactions to the kernel through the `nft` program.
//!
//! The script goes to `nft -f -` on standard input as plain text: no shell is involved and
//! nothing from the API reaches a command line. Text rather than nft's JSON because the
//! table is small enough to render by hand, the result reads like `nft list table` output
//! when debugging, and no JSON model of the nft grammar has to be kept in step with it.
//! `nft` applies a script as one netlink batch, so a sync is atomic: packets see the table
//! before it or after it.

use std::io;
use std::process::Stdio;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use v8s_api::client::BoxFuture;

use crate::ruleset::{self, Family, Op};

/// How much of nft's complaint is kept.
const STDERR_MAX: usize = 2048;

#[derive(Debug, thiserror::Error)]
pub enum NftError {
    #[error("running nft: {0}")]
    Io(#[from] io::Error),
    #[error("nft rejected the transaction: {0}")]
    Rejected(String),
}

pub trait Nft: Send {
    /// Applies `ops` to the table of `family` as one transaction.
    fn run<'a>(
        &'a mut self,
        family: Family,
        mark: u32,
        ops: &'a [Op<'a>],
    ) -> BoxFuture<'a, Result<(), NftError>>;
}

/// The `nft` found on `PATH`.
#[derive(Debug, Default)]
pub struct NftCommand;

impl Nft for NftCommand {
    fn run<'a>(
        &'a mut self,
        family: Family,
        mark: u32,
        ops: &'a [Op<'a>],
    ) -> BoxFuture<'a, Result<(), NftError>> {
        let script = ruleset::render(family, mark, ops);
        Box::pin(async move {
            let mut child = Command::new("nft")
                .args(["-f", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                // nft may stop reading at the first error; its exit status tells.
                let _ = stdin.write_all(script.as_bytes()).await;
            }
            let output = child.wait_with_output().await?;
            if output.status.success() {
                return Ok(());
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            let end = stderr
                .char_indices()
                .map(|(i, _)| i)
                .find(|i| *i >= STDERR_MAX)
                .unwrap_or(stderr.len());
            Err(NftError::Rejected(stderr[..end].trim().to_owned()))
        })
    }
}
