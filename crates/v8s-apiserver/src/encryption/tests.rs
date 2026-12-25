use v8s_crypto::alg::Aead;
use v8s_store::{Backend, Batch, Config, Expect, Memory, Op, OpenError, Record};

use super::kms::fake::{Fake, socket};
use super::*;

const SECRET: &str = "/core/secrets/default/a";
const CONFIGMAP: &str = "/core/configmaps/default/a";
const DEPLOYMENT: &str = "/apps/deployments/default/a";
const EVENT: &str = "/core/events/default/a";

fn key(id: &str, fill: u8) -> SealingKey {
    SealingKey::new(id, Aead::XChaCha20Poly1305, &[fill; 32]).unwrap()
}

fn own() -> Arc<Keyring> {
    Arc::new(Keyring::new(key("1", 1)))
}

/// Entries as `resources => providers`, one a line.
fn file(entries: &[(&str, &[&str])]) -> String {
    let mut text = "apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\n\
                    resources:\n"
        .to_owned();
    for (resources, providers) in entries {
        text += &format!("- resources: [{resources}]\n  providers:\n");
        for provider in *providers {
            text += &format!("  - {provider}\n");
        }
    }
    text
}

fn configured(entries: &[(&str, &[&str])]) -> Arc<Rules> {
    let entries = config::parse(file(entries).as_bytes()).unwrap();
    Arc::new(Rules::configured(entries, own()).unwrap())
}

const AES_A: &str = "aescbc: {keys: [{name: a, secret: AAAAAAAAAAAAAAAAAAAAAA==}]}";
const AES_B: &str = "aescbc: {keys: [{name: b, secret: AQEBAQEBAQEBAQEBAQEBAQ==}]}";
const AES_BA: &str = "aescbc: {keys: [{name: b, secret: AQEBAQEBAQEBAQEBAQEBAQ==}, {name: a, \
                      secret: AAAAAAAAAAAAAAAAAAAAAA==}]}";
const IDENTITY: &str = "identity: {}";

fn seal(rules: &Rules, path: &str) -> Bytes {
    rules
        .seal(path.as_bytes(), &Bytes::from_static(b"{\"hunter2\":1}"))
        .unwrap()
}

fn opens(rules: &Rules, path: &str, stored: &Bytes) -> bool {
    match rules.open(path.as_bytes(), stored) {
        Ok(opened) => {
            assert_eq!(opened, "{\"hunter2\":1}");
            true
        }
        Err(_) => false,
    }
}

fn refusal(rules: &Rules, path: &str, stored: &Bytes) -> String {
    let refused = rules.open(path.as_bytes(), stored);
    refused.unwrap_err().to_string()
}

fn sealed_with(stored: &Bytes) -> Option<&str> {
    seal::key_id(stored)
}

fn put(path: &str, value: &str) -> Op {
    Op::Put {
        revision_at: None,
        key: Bytes::copy_from_slice(path.as_bytes()),
        value: Bytes::copy_from_slice(value.as_bytes()),
        expect: Expect::Any,
        ttl: None,
    }
}

fn store_config(sealer: Arc<dyn Sealer>) -> Config {
    crate::registry::Registry::store_config(Config {
        sealer: Some(sealer),
        ..Config::default()
    })
}

fn records(disk: &Memory) -> Vec<Record> {
    let mut records = Vec::new();
    disk.clone()
        .load(&mut |record| records.push(record))
        .unwrap();
    records
}

#[test]
fn without_a_configuration_secrets_alone_are_sealed() {
    let rules = Rules::builtin(own());
    let secret = seal(&rules, SECRET);
    assert_eq!(sealed_with(&secret), Some("1"));
    assert!(opens(&rules, SECRET, &secret));
    assert_eq!(seal(&rules, CONFIGMAP), "{\"hunter2\":1}");

    let clear = Bytes::from_static(b"{\"hunter2\":1}");
    assert!(refusal(&rules, SECRET, &clear).contains("stored in the clear"));
    // What a configuration sealed is not passed on as if it were the value.
    let configured = configured(&[("configmaps", &[AES_A])]);
    let sealed = seal(&configured, CONFIGMAP);
    let error = refusal(&rules, CONFIGMAP, &sealed);
    assert!(error.contains("aescbc:a"), "{error}");
}

#[test]
fn the_most_specific_rule_decides() {
    let rules = configured(&[
        ("deployments.apps", &[IDENTITY]),
        ("'*.apps'", &[AES_A]),
        ("'*.*'", &[AES_B]),
    ]);
    assert_eq!(sealed_with(&seal(&rules, DEPLOYMENT)), None);
    let replicaset = seal(&rules, "/apps/replicasets/default/a");
    assert_eq!(sealed_with(&replicaset), Some("aescbc:a"));
    for path in [SECRET, CONFIGMAP, EVENT, "/example.com/widgets/a"] {
        assert_eq!(sealed_with(&seal(&rules, path)), Some("aescbc:b"), "{path}");
    }
    // Not objects: nothing would ever write them anew.
    assert_eq!(
        sealed_with(&seal(&rules, "/core/servicenodeports/30000")),
        None
    );
    assert_eq!(sealed_with(&seal(&rules, "vibernetes/join/token/x")), None);
}

#[test]
fn the_first_key_writes_and_the_others_read() {
    let old = configured(&[("secrets", &[AES_A])]);
    let value = seal(&old, SECRET);
    let rotated = configured(&[("secrets", &[AES_BA])]);
    assert!(opens(&rotated, SECRET, &value));
    assert!(rotated.needs_reseal(SECRET.as_bytes(), &value));
    let anew = seal(&rotated, SECRET);
    assert_eq!(sealed_with(&anew), Some("aescbc:b"));
    assert!(!rotated.needs_reseal(SECRET.as_bytes(), &anew));
    let without = configured(&[("secrets", &[AES_B])]);
    assert!(opens(&without, SECRET, &anew) && !opens(&without, SECRET, &value));

    // The same resource named again adds its providers.
    let split = configured(&[("secrets", &[AES_B]), ("secrets", &[AES_BA])]);
    assert!(opens(&split, SECRET, &value) && opens(&split, SECRET, &anew));
    let other = "aescbc: {keys: [{name: a, secret: AQEBAQEBAQEBAQEBAQEBAQ==}]}";
    let entries = file(&[("secrets", &[AES_A, other])]);
    let ambiguous = Rules::configured(config::parse(entries.as_bytes()).unwrap(), own());
    assert!(matches!(
        ambiguous.err(),
        Some(EncryptionError::AmbiguousKey { .. })
    ));
}

#[test]
fn secrets_stay_sealed_unless_named() {
    let default = seal(&Rules::builtin(own()), SECRET);
    // Introducing a configuration reads what was sealed before it.
    let introduced = configured(&[("secrets", &[AES_A])]);
    assert!(opens(&introduced, SECRET, &default));
    assert!(introduced.needs_reseal(SECRET.as_bytes(), &default));

    let unnamed: [&[(&str, &[&str])]; 3] = [
        &[("configmaps", &[AES_A])],
        &[("'*.*'", &[IDENTITY])],
        &[("'*.'", &[IDENTITY, AES_A])],
    ];
    for entries in unnamed {
        let rules = configured(entries);
        assert_eq!(sealed_with(&seal(&rules, SECRET)), Some("1"));
        assert!(!rules.needs_reseal(SECRET.as_bytes(), &default));
    }
    let named = configured(&[("secrets", &[IDENTITY, AES_A])]);
    assert_eq!(sealed_with(&seal(&named, SECRET)), None);
    for sealed in [default, seal(&introduced, SECRET)] {
        assert!(opens(&named, SECRET, &sealed));
        assert!(named.needs_reseal(SECRET.as_bytes(), &sealed));
    }
}

#[test]
fn values_in_the_clear_are_read_only_through_identity() {
    let clear = Bytes::from_static(b"{\"hunter2\":1}");
    let strict = configured(&[("configmaps", &[AES_A])]);
    assert!(!opens(&strict, CONFIGMAP, &clear));
    let migrating = configured(&[("configmaps", &[AES_A, IDENTITY])]);
    assert!(opens(&migrating, CONFIGMAP, &clear));
    assert!(migrating.needs_reseal(CONFIGMAP.as_bytes(), &clear));
}

#[tokio::test]
async fn secrets_are_sealed_at_rest_rotated_lazily_and_tampering_fails_the_open() {
    let own = |ring: Keyring| store_config(Arc::new(Rules::builtin(Arc::new(ring))));
    let disk = Memory::new();
    let first = own(Keyring::new(key("k1", 1)));
    let store = Store::open(Box::new(disk.clone()), first).unwrap();
    for name in ["a", "b"] {
        let path = format!("/core/secrets/{name}");
        store.commit(vec![put(&path, "hunter2")]).await.unwrap();
    }
    store.shutdown().await;
    let sealed = records(&disk);
    assert!(
        sealed
            .iter()
            .all(|r| !r.value.windows(7).any(|w| w == b"hunter2"))
    );

    let rotated = Keyring::new(key("k2", 2))
        .with_retired(key("k1", 1))
        .unwrap();
    let store = Store::open(Box::new(disk.clone()), own(rotated)).unwrap();
    assert_eq!(store.get(b"/core/secrets/a").unwrap().bytes, "hunter2");
    assert_eq!(store.reseal(Bytes::new()).await.unwrap(), 2);
    store.shutdown().await;

    // After resealing the old key is no longer needed.
    let alone = || own(Keyring::new(key("k2", 2)));
    let store = Store::open(Box::new(disk.clone()), alone()).unwrap();
    assert_eq!(store.get(b"/core/secrets/b").unwrap().bytes, "hunter2");
    store.shutdown().await;

    // An envelope moved to another key path does not open.
    let mut moved = records(&disk).remove(0);
    moved.key = Bytes::from("/core/secrets/b");
    disk.clone()
        .apply(&Batch {
            puts: vec![moved],
            ..Batch::default()
        })
        .unwrap();
    let Err(OpenError::Unseal { key, .. }) = Store::open(Box::new(disk), alone()) else {
        panic!("expected the open to fail");
    };
    assert_eq!(key, "/core/secrets/b");
}

struct File(PathBuf);

impl File {
    fn new(name: &str, text: &str) -> Self {
        let name = format!("v8s-encryption-{name}-{}.yaml", std::process::id());
        let file = Self(std::env::temp_dir().join(name));
        file.write(text);
        file
    }

    fn write(&self, text: &str) {
        crate::pki::write_private(&self.0, text.as_bytes()).unwrap();
    }
}

impl Drop for File {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[tokio::test]
async fn a_service_wraps_the_keys_and_nothing_opens_without_it() {
    let fake = Fake::start(&socket("store"));
    let kms = format!(
        "kms: {{apiVersion: v2, name: vault, endpoint: 'unix://{}'}}",
        fake.socket.display()
    );
    let entries = file(&[("secrets, configmaps", &[&kms])]);
    let file = File::new("service", &entries);
    let encryption = Encryption::load(&file.0, own()).unwrap();
    assert!(encryption.uses_plugins());
    encryption.ready().await.unwrap();
    assert_eq!(encryption.check(), Ok(()));

    let disk = Memory::new();
    let config = store_config(encryption.sealer());
    let store = Store::open(Box::new(disk.clone()), config).unwrap();
    for path in [SECRET, CONFIGMAP, DEPLOYMENT] {
        store.commit(vec![put(path, "hunter2")]).await.unwrap();
    }
    for record in records(&disk) {
        let clear = record.value.windows(7).any(|w| w == b"hunter2");
        assert_eq!(clear, record.key == DEPLOYMENT);
    }
    let dump = store.dump().await.unwrap();
    store.shutdown().await;

    // Neither a restart nor a restore works without the configuration, and both say so.
    let plain = || store_config(Arc::new(Rules::builtin(own())));
    let refused = Store::open(Box::new(disk.clone()), plain()).err().unwrap();
    assert!(refused.to_string().contains("KMS provider \"vault\""));
    let empty = Store::open(Box::new(Memory::new()), plain()).unwrap();
    let refused = empty
        .install(dump, v8s_store::Position::default())
        .await
        .unwrap_err()
        .to_string();
    assert!(refused.contains("KMS provider \"vault\""), "{refused}");
    assert!(empty.get(SECRET.as_bytes()).is_none());

    let again = Encryption::load(&file.0, own()).unwrap();
    again.ready().await.unwrap();
    let store = Store::open(Box::new(disk), store_config(again.sealer())).unwrap();
    assert_eq!(store.get(SECRET.as_bytes()).unwrap().bytes, "hunter2");
    store.shutdown().await;
}

#[tokio::test]
async fn names_of_nothing_that_is_served_are_told() {
    let rules = configured(&[
        (
            "secrets, configmap, deployments.apps, deployments",
            &[AES_A],
        ),
        ("widgets.example.com, gadgets.example.com", &[AES_A]),
        (
            "'*.batch', '*.example.com', '*.sub.example.com', '*.'",
            &[AES_A],
        ),
        ("'*.*'", &[AES_A]),
    ]);
    let store = Store::open(
        Box::new(Memory::new()),
        store_config(Arc::new(Rules::builtin(own()))),
    )
    .unwrap();
    let told = |known: &[&str]| {
        let mut unknown = rules.unknown(&store);
        unknown.sort_unstable();
        assert_eq!(unknown, known);
    };
    told(&[
        "*.example.com",
        "*.sub.example.com",
        "configmap",
        "deployments",
        "gadgets.example.com",
        "widgets.example.com",
    ]);
    let definition = format!("{DEFINITIONS}widgets.example.com");
    store.commit(vec![put(&definition, "{}")]).await.unwrap();
    told(&[
        "*.sub.example.com",
        "configmap",
        "deployments",
        "gadgets.example.com",
    ]);
    store.shutdown().await;
}

#[tokio::test]
async fn a_changed_file_is_taken_up_only_if_everything_opens() {
    let file = File::new("reload", &file(&[("secrets", &[AES_A])]));
    let write = |entries: &[(&str, &[&str])]| file.write(&self::file(entries));
    let encryption = Encryption::load(&file.0, own()).unwrap();
    assert!(!encryption.uses_plugins());
    let disk = Memory::new();
    let config = store_config(encryption.sealer());
    let store = Store::open(Box::new(disk.clone()), config).unwrap();
    store.commit(vec![put(SECRET, "hunter2")]).await.unwrap();
    assert!(!encryption.reload(&store).await.unwrap());

    write(&[("secrets", &[AES_B])]);
    let refused = encryption.reload(&store).await.unwrap_err().to_string();
    assert!(refused.contains(SECRET), "{refused}");
    file.write("resources: []");
    assert!(encryption.reload(&store).await.is_err());
    store.commit(vec![put(CONFIGMAP, "x")]).await.unwrap();

    let id = || {
        let secret = records(&disk).into_iter().find(|r| r.key == SECRET);
        seal::key_id(&secret.unwrap().value).unwrap().to_owned()
    };
    write(&[("secrets", &[AES_BA])]);
    assert!(encryption.reload(&store).await.unwrap());
    assert!(!encryption.reload(&store).await.unwrap());
    assert!(store.is_stale(SECRET.as_bytes()));
    assert_eq!(id(), "aescbc:a");
    store.commit(vec![put(SECRET, "hunter2")]).await.unwrap();
    assert_eq!(id(), "aescbc:b");

    // Now the former key can go. The file has to stay the owner's alone.
    write(&[("secrets", &[AES_B])]);
    let set_mode = |mode| {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
        std::fs::set_permissions(&file.0, mode).unwrap();
    };
    set_mode(0o640);
    let refused = Encryption::load(&file.0, own()).err().unwrap().to_string();
    assert!(refused.contains("chmod 600"), "{refused}");
    assert!(encryption.reload(&store).await.is_err());
    set_mode(0o400);
    assert!(encryption.reload(&store).await.unwrap());
    store.shutdown().await;
}

#[tokio::test]
async fn an_exchanged_service_key_makes_what_it_sealed_stale() {
    let fake = Fake::start(&socket("stale"));
    let kms = format!(
        "kms: {{apiVersion: v2, name: vault, endpoint: 'unix://{}'}}",
        fake.socket.display()
    );
    let file = File::new("stale", &file(&[("secrets", &[&kms])]));
    let encryption = Encryption::load(&file.0, own()).unwrap();
    encryption.ready().await.unwrap();
    let disk = Memory::new();
    let config = store_config(encryption.sealer());
    let store = Store::open(Box::new(disk.clone()), config).unwrap();
    store.commit(vec![put(SECRET, "hunter2")]).await.unwrap();
    store.shutdown().await;

    *fake.key_id.lock().unwrap() = "key-2".to_owned();
    let encryption = Encryption::load(&file.0, own()).unwrap();
    encryption.ready().await.unwrap();
    let store = Store::open(Box::new(disk), store_config(encryption.sealer())).unwrap();
    let stale = async {
        while !store.is_stale(SECRET.as_bytes()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        () = encryption.run(&store, false) => {}
        () = stale => {}
        () = tokio::time::sleep(Duration::from_secs(20)) => panic!("not noticed"),
    }
    store.commit(vec![put(SECRET, "hunter2")]).await.unwrap();
    assert!(!store.is_stale(SECRET.as_bytes()));
    store.shutdown().await;
}

#[tokio::test]
async fn a_server_has_the_data_key_of_another_before_it_seals_with_it() {
    let fake = Fake::start(&socket("told"));
    let kms = format!(
        "kms: {{apiVersion: v2, name: vault, endpoint: 'unix://{}'}}",
        fake.socket.display()
    );
    let (one, two) = (
        configured(&[("secrets", &[&kms])]),
        configured(&[("secrets", &[&kms])]),
    );
    one.healthy().await.unwrap();
    two.healthy().await.unwrap();
    let config = store_config(Arc::clone(&one) as Arc<dyn Sealer>);
    let store = Store::open(Box::new(Memory::new()), config).unwrap();
    let mut exchange = Exchange::default();
    exchange.run(&store, &one).await;
    let revision = store.revision();
    exchange.run(&store, &one).await;
    assert_eq!(store.revision(), revision);
    Exchange::default().run(&store, &two).await;
    assert_eq!(fake.count("Decrypt"), 1);

    drop(fake);
    assert!(opens(&two, SECRET, &seal(&one, SECRET)));
    assert!(!opens(&one, SECRET, &seal(&two, SECRET)));
    store.shutdown().await;
}
