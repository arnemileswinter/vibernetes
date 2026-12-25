//! Standing join tokens: one secret that the servers of a control plane have in a file,
//! for hosts that are declared before the control plane exists. A server that is no member
//! and one that is prove to each other that they hold it. It is never sent, and what
//! proves it on one connection proves nothing on another.

use std::path::Path;
use std::time::SystemTime;

use v8s_consensus::tls::Question;
use v8s_consensus::{KeyPin, NodeId, net};
use v8s_store::{Expect, Op, Range};

use super::{
    ADMITTED, Admission, Error, admitted, encode_welcome, expiry, hex, secret_text, shared_files,
    turned_away, unhex, unix,
};

pub(super) const PREFIX: &str = "v8s-standing.";

pub(super) struct Standing([u8; 32]);

impl Standing {
    fn parse(text: &str) -> Option<Self> {
        let secret = unhex(text.trim().strip_prefix(PREFIX)?)?;
        Some(Self(secret.try_into().ok()?))
    }

    pub(super) fn load(path: &Path) -> Result<Self, Error> {
        Self::read(&secret_text(path)?, path)
    }

    /// The token in `text`, the contents of the file at `path`.
    pub(super) fn read(text: &str, path: &Path) -> Result<Self, Error> {
        let token = Self::parse(text)
            .ok_or_else(|| format!("{}: not a standing join token", path.display()))?;
        if v8s_crypto::secret::is_guessable(&hex(&token.0)) {
            return Err(format!(
                "{}: its secret can be guessed: only a token that `vibernetes member \
                 standing-token` made is safe",
                path.display()
            )
            .into());
        }
        Ok(token)
    }

    pub(super) fn secret(&self) -> &[u8] {
        &self.0
    }
}

/// Makes a standing join token, for no control plane in particular.
///
/// # Errors
/// The system has no random numbers.
pub fn generate() -> Result<String, Error> {
    Ok(format!(
        "{PREFIX}{}",
        hex(&v8s_crypto::random::bytes::<32>()?)
    ))
}

/// Answers a server that asks to be let in with the standing token, the id it will have
/// and the pin of its key. The file is read for every question, so that a token taken
/// out of it lets nobody in from then on.
pub(super) async fn admit(
    dir: &Path,
    cluster: u64,
    file: Option<&Path>,
    admitting: &Admission,
    question: &Question,
) -> Option<Vec<u8>> {
    let Some(file) = file else {
        turned_away("it has a standing join token and this server has none");
        return None;
    };
    let Ok(held) = Standing::load(file) else {
        turned_away("this server's --join-token-file holds no standing join token");
        return None;
    };
    let Some(asked) = question.asked_with(held.secret()) else {
        turned_away("its standing join token is not this server's");
        return None;
    };
    let (node, key) = asked.split_at_checked(8)?;
    let node = NodeId::from_le_bytes(node.try_into().ok()?);
    let key = KeyPin(key.try_into().ok()?);
    let admitting = admitting.get()?;
    let net = admitting.net.upgrade()?;
    let members = admitting.node.status().await?.membership;
    if members.members.contains_key(&node) {
        turned_away("the id it chose is a member's");
        return None;
    }
    let now = unix(SystemTime::now());
    let record = admitted(node);
    let pin = hex(&key.0);
    if let Some(held) = admitting.store.get(&record)
        && expiry(&held.bytes) > now
        && held.bytes.split(|byte| *byte == b' ').nth(1) != Some(pin.as_bytes())
    {
        turned_away("the id it chose is that of another server that is joining");
        return None;
    }
    let from = dir.to_owned();
    let Ok(Ok(files)) = tokio::task::spawn_blocking(move || shared_files(&from)).await else {
        tracing::warn!("cannot read what a joining server needs");
        return None;
    };
    let until = now + i64::try_from(net::ADMISSION.as_secs()).unwrap_or(i64::MAX);
    let earlier = admitting.store.range(Range {
        prefix: ADMITTED,
        after: None,
        revision: None,
        limit: 0,
    });
    let mut ops: Vec<Op> = earlier
        .ok()?
        .items
        .into_iter()
        .filter(|item| expiry(&item.value.bytes) <= now && item.key != record)
        .map(|item| Op::Delete {
            key: item.key,
            last: None,
            revision_at: None,
            expect: Expect::Any,
        })
        .collect();
    ops.push(Op::Put {
        key: record,
        value: format!("{until} {pin} {cluster:016x}").into(),
        revision_at: None,
        expect: Expect::Any,
        ttl: None,
    });
    if let Err(error) = admitting.store.commit(ops).await {
        tracing::warn!(%error, "cannot record whom the standing token lets in; nobody is let in");
        return None;
    }
    net.admit(node, key);
    tracing::info!(node, "let a server in that has the standing join token");
    Some(question.answer_with(held.secret(), &encode_welcome(cluster, &members, &files)))
}

#[cfg(test)]
mod tests {
    use v8s_apiserver::pki::write_private;

    use super::*;

    #[test]
    fn a_standing_token_is_its_owners_alone_and_no_other_token() {
        let made = generate().unwrap();
        let read = Standing::parse(&format!("{made}\n")).unwrap();
        assert_eq!(format!("{PREFIX}{}", hex(read.secret())), made);
        assert_ne!(made, generate().unwrap());
        for bad in [
            "",
            "v8s-standing",
            PREFIX,
            &made[..made.len() - 2],
            &made[4..],
        ] {
            assert!(Standing::parse(bad).is_none(), "{bad:?}");
        }

        let path = std::env::temp_dir().join(format!("v8s-standing-{}", std::process::id()));
        let missing = Standing::load(&path).err().unwrap().to_string();
        assert!(
            missing.starts_with(&path.display().to_string()),
            "{missing}"
        );
        write_private(&path, made.as_bytes()).unwrap();
        assert!(Standing::load(&path).is_ok());
        for chosen in ["00".repeat(32), "0123456789abcdef".repeat(4)] {
            let file = format!("{PREFIX}{chosen}");
            assert!(Standing::read(&file, &path).is_err(), "{chosen}");
        }
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .unwrap();
        assert!(Standing::load(&path).is_err());
        std::fs::remove_file(&path).unwrap();
    }
}
