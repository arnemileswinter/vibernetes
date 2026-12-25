//! The file that carries prepared claims over a restart of the agent. Name, envelope,
//! checksum and field names are the kubelet's, so either can continue from the other's
//! file.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize};

pub(super) const FILE: &str = "dra_manager_state";
const KIND: &str = "DRACheckpoint";
const API_VERSION: &str = "checkpoint.dra.kubelet.k8s.io/v1";

#[derive(Debug, thiserror::Error)]
pub(super) enum CheckpointError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("malformed checkpoint: {0}")]
    Malformed(#[from] serde_json::Error),
    #[error("checkpoint is corrupted: checksum {actual}, expected {expected}")]
    Corrupt { actual: u32, expected: u32 },
}

fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub(super) struct Member {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Device {
    pub pool_name: String,
    pub device_name: String,
    #[serde(rename = "ShareID", default)]
    pub share_id: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub request_names: Vec<String>,
    #[serde(rename = "CDIDeviceIDs", default, deserialize_with = "null_as_default")]
    pub cdi_device_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub(super) struct DriverState {
    #[serde(rename = "Devices", default, deserialize_with = "null_as_default")]
    pub devices: Vec<Device>,
    #[serde(
        rename = "skipNodeOperations",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub skip_node_operations: Vec<String>,
}

/// What is known of one claim that is, or is being, prepared on this node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct ClaimInfoState {
    #[serde(rename = "ClaimUID")]
    pub claim_uid: String,
    pub claim_name: String,
    pub namespace: String,
    #[serde(rename = "PodUIDs", default, deserialize_with = "null_as_default")]
    pub pod_uids: BTreeMap<String, Member>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub driver_state: BTreeMap<String, DriverState>,
}

#[derive(Serialize, Deserialize)]
struct Data {
    kind: String,
    #[serde(rename = "apiVersion")]
    api_version: String,
    #[serde(
        rename = "ClaimInfoStateList",
        default,
        deserialize_with = "null_as_default"
    )]
    claims: Vec<ClaimInfoState>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Envelope {
    data: String,
    checksum: u32,
}

/// CRC-32 with the IEEE polynomial.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

pub(super) fn encode(claims: Vec<ClaimInfoState>) -> Result<Vec<u8>, CheckpointError> {
    let data = serde_json::to_string(&Data {
        kind: KIND.to_owned(),
        api_version: API_VERSION.to_owned(),
        claims,
    })?;
    let checksum = crc32(data.as_bytes());
    Ok(serde_json::to_vec(&Envelope { data, checksum })?)
}

pub(super) fn decode(bytes: &[u8]) -> Result<Vec<ClaimInfoState>, CheckpointError> {
    let envelope: Envelope = serde_json::from_slice(bytes)?;
    let expected = crc32(envelope.data.as_bytes());
    if expected != envelope.checksum {
        return Err(CheckpointError::Corrupt {
            actual: envelope.checksum,
            expected,
        });
    }
    let data: Data = serde_json::from_str(&envelope.data)?;
    Ok(data.claims)
}

/// Replaces the file at `path` so that a crash leaves either the old or the new content.
pub(crate) fn write_atomically(path: &Path, content: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let staging = path.with_extension("tmp");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&staging)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::rename(&staging, path)?;
    fs::File::open(dir)?.sync_all()
}

pub(super) struct Checkpointer {
    path: PathBuf,
}

impl Checkpointer {
    pub(super) fn new(dir: &Path) -> Self {
        Self {
            path: dir.join(FILE),
        }
    }

    /// The claims of the file; none when there is no file yet.
    pub(super) fn load(&self) -> Result<Vec<ClaimInfoState>, CheckpointError> {
        match fs::read(&self.path) {
            Ok(bytes) => decode(&bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn store(&self, claims: Vec<ClaimInfoState>) -> Result<(), CheckpointError> {
        Ok(write_atomically(&self.path, &encode(claims)?)?)
    }

    /// Moves a file that cannot be read out of the way, keeping it for inspection.
    pub(super) fn set_aside(&self) {
        let _ = fs::rename(&self.path, self.path.with_extension("corrupt"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SINGLE: &str = r#"{"Data":"{\"kind\":\"DRACheckpoint\",\"apiVersion\":\"checkpoint.dra.kubelet.k8s.io/v1\",\"ClaimInfoStateList\":[{\"ClaimUID\":\"067798be-454e-4be4-9047-1aa06aea63f7\",\"ClaimName\":\"example\",\"Namespace\":\"default\",\"PodUIDs\":{\"139cdb46-f989-4f17-9561-ca10cfb509a6\":{}},\"DriverState\":{\"test-driver.cdi.k8s.io\":{\"Devices\":[{\"PoolName\":\"worker-1\",\"DeviceName\":\"dev-1\",\"ShareID\":null,\"RequestNames\":[\"test request\"],\"CDIDeviceIDs\":[\"example.com/example=cdi-example\"]}]}}}]}","Checksum":2570581864}"#;
    const SHARE_ID: &str = r#"{"Data":"{\"kind\":\"DRACheckpoint\",\"apiVersion\":\"checkpoint.dra.kubelet.k8s.io/v1\",\"ClaimInfoStateList\":[{\"ClaimUID\":\"067798be-454e-4be4-9047-1aa06aea63f7\",\"ClaimName\":\"example\",\"Namespace\":\"default\",\"PodUIDs\":{\"139cdb46-f989-4f17-9561-ca10cfb509a6\":{}},\"DriverState\":{\"test-driver.cdi.k8s.io\":{\"Devices\":[{\"PoolName\":\"worker-1\",\"DeviceName\":\"dev-1\",\"ShareID\":\"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\",\"RequestNames\":[\"test request\"],\"CDIDeviceIDs\":[\"example.com/example=cdi-example\"]}]}}}]}","Checksum":736302156}"#;
    const MULTIPLE_DEVICES: &str = r#"{"Data":"{\"kind\":\"DRACheckpoint\",\"apiVersion\":\"checkpoint.dra.kubelet.k8s.io/v1\",\"ClaimInfoStateList\":[{\"ClaimUID\":\"067798be-454e-4be4-9047-1aa06aea63f7\",\"ClaimName\":\"example\",\"Namespace\":\"default\",\"PodUIDs\":{\"139cdb46-f989-4f17-9561-ca10cfb509a6\":{}},\"DriverState\":{\"test-driver.cdi.k8s.io\":{\"Devices\":[{\"PoolName\":\"worker-1\",\"DeviceName\":\"dev-1\",\"ShareID\":null,\"RequestNames\":[\"test request\"],\"CDIDeviceIDs\":[\"example.com/example=cdi-example\"]},{\"PoolName\":\"worker-1\",\"DeviceName\":\"dev-2\",\"ShareID\":null,\"RequestNames\":[\"test request\"],\"CDIDeviceIDs\":[\"example.com/example=cdi-example\"]}]}}}]}","Checksum":1223221469}"#;
    const TWO_CLAIMS: &str = r#"{"Data":"{\"kind\":\"DRACheckpoint\",\"apiVersion\":\"checkpoint.dra.kubelet.k8s.io/v1\",\"ClaimInfoStateList\":[{\"ClaimUID\":\"067798be-454e-4be4-9047-1aa06aea63f7\",\"ClaimName\":\"example-1\",\"Namespace\":\"default\",\"PodUIDs\":{\"139cdb46-f989-4f17-9561-ca10cfb509a6\":{}},\"DriverState\":{\"test-driver.cdi.k8s.io\":{\"Devices\":[{\"PoolName\":\"worker-1\",\"DeviceName\":\"dev-1\",\"ShareID\":null,\"RequestNames\":[\"test request\"],\"CDIDeviceIDs\":[\"example.com/example=cdi-example\"]}]}}},{\"ClaimUID\":\"4cf8db2d-06c0-7d70-1a51-e59b25b2c16c\",\"ClaimName\":\"example-2\",\"Namespace\":\"default\",\"PodUIDs\":{\"139cdb46-f989-4f17-9561-ca10cfb509a6\":{}},\"DriverState\":{\"test-driver.cdi.k8s.io\":{\"Devices\":[{\"PoolName\":\"worker-1\",\"DeviceName\":\"dev-2\",\"ShareID\":null,\"RequestNames\":null,\"CDIDeviceIDs\":null}]}}}]}","Checksum":2820117767}"#;
    const WRONG_CHECKSUM: &str = r#"{"Data":"{\"kind\":\"DRACheckpoint\",\"apiVersion\":\"checkpoint.dra.kubelet.k8s.io/v1\",\"Entries\":[{\"ClaimUID\":\"067798be-454e-4be4-9047-1aa06aea63f7\",\"ClaimName\":\"example-1\",\"Namespace\":\"default\",\"PodUIDs\":{\"139cdb46-f989-4f17-9561-ca10cfb509a6\":{}},\"DriverState\":{\"test-driver.cdi.k8s.io\":{\"Devices\":[{\"PoolName\":\"worker-1\",\"DeviceName\":\"dev-1\",\"RequestNames\":[\"test request\"],\"CDIDeviceIDs\":[\"example.com/example=cdi-example\"]}]}}},{\"ClaimUID\":\"4cf8db2d-06c0-7d70-1a51-e59b25b2c16c\",\"ClaimName\":\"example-2\",\"Namespace\":\"default\",\"PodUIDs\":{\"139cdb46-f989-4f17-9561-ca10cfb509a6\":{}},\"DriverState\":{\"test-driver.cdi.k8s.io\":{\"Devices\":[{\"PoolName\":\"worker-1\",\"DeviceName\":\"dev-2\",\"RequestNames\":null,\"CDIDeviceIDs\":null}]}}}]}","Checksum":2930258365}"#;
    const INVALID_JSON: &str = r#"{"#;
    const WITHOUT_REQUEST_NAMES: &str = r#"{"Data":"{\"kind\":\"DRACheckpoint\",\"apiVersion\":\"checkpoint.dra.kubelet.k8s.io/v1\",\"ClaimInfoStateList\":[{\"ClaimUID\":\"067798be-454e-4be4-9047-1aa06aea63f7\",\"ClaimName\":\"example\",\"Namespace\":\"default\",\"PodUIDs\":{\"139cdb46-f989-4f17-9561-ca10cfb509a6\":{}},\"DriverState\":{\"test-driver.cdi.k8s.io\":{\"Devices\":[{\"PoolName\":\"worker-1\",\"DeviceName\":\"dev-1\",\"CDIDeviceIDs\":[\"example.com/example=cdi-example\"]}]}}}]}","Checksum":1137250765}"#;
    const OLDER_VERSION: &str = r#"{"Data":"{\"kind\":\"DRACheckpoint\",\"apiVersion\":\"checkpoint.dra.kubelet.k8s.io/v0\",\"ClaimInfoStateList\":[{\"ClaimUID\":\"067798be-454e-4be4-9047-1aa06aea63f7\",\"ClaimName\":\"example\",\"Namespace\":\"default\",\"PodUIDs\":{\"139cdb46-f989-4f17-9561-ca10cfb509a6\":{}},\"DriverState\":{\"test-driver.cdi.k8s.io\":{\"Devices\":[{\"PoolName\":\"worker-1\",\"DeviceName\":\"dev-1\",\"CDIDeviceIDs\":[\"example.com/example=cdi-example\"]}]}}}]}","Checksum":1284376732}"#;

    fn device(name: &str, share_id: Option<&str>, request: bool) -> Device {
        Device {
            pool_name: "worker-1".to_owned(),
            device_name: name.to_owned(),
            share_id: share_id.map(str::to_owned),
            request_names: if request {
                vec!["test request".to_owned()]
            } else {
                Vec::new()
            },
            cdi_device_ids: vec!["example.com/example=cdi-example".to_owned()],
        }
    }

    fn claim(name: &str, uid: &str, devices: Vec<Device>) -> ClaimInfoState {
        ClaimInfoState {
            claim_uid: uid.to_owned(),
            claim_name: name.to_owned(),
            namespace: "default".to_owned(),
            pod_uids: BTreeMap::from([(
                "139cdb46-f989-4f17-9561-ca10cfb509a6".to_owned(),
                Member {},
            )]),
            driver_state: BTreeMap::from([(
                "test-driver.cdi.k8s.io".to_owned(),
                DriverState {
                    devices,
                    skip_node_operations: Vec::new(),
                },
            )]),
        }
    }

    const UID: &str = "067798be-454e-4be4-9047-1aa06aea63f7";

    #[test]
    fn checkpoints_of_the_kubelet_are_read() {
        let bare = Device {
            cdi_device_ids: Vec::new(),
            ..device("dev-2", None, false)
        };
        let cases = [
            (
                SINGLE,
                vec![claim("example", UID, vec![device("dev-1", None, true)])],
            ),
            (
                SHARE_ID,
                vec![claim(
                    "example",
                    UID,
                    vec![device(
                        "dev-1",
                        Some("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
                        true,
                    )],
                )],
            ),
            (
                MULTIPLE_DEVICES,
                vec![claim(
                    "example",
                    UID,
                    vec![device("dev-1", None, true), device("dev-2", None, true)],
                )],
            ),
            (
                TWO_CLAIMS,
                vec![
                    claim("example-1", UID, vec![device("dev-1", None, true)]),
                    claim(
                        "example-2",
                        "4cf8db2d-06c0-7d70-1a51-e59b25b2c16c",
                        vec![bare],
                    ),
                ],
            ),
            (
                WITHOUT_REQUEST_NAMES,
                vec![claim("example", UID, vec![device("dev-1", None, false)])],
            ),
            (
                OLDER_VERSION,
                vec![claim("example", UID, vec![device("dev-1", None, false)])],
            ),
        ];
        for (content, expected) in cases {
            assert_eq!(decode(content.as_bytes()).unwrap(), expected, "{content}");
        }
    }

    #[test]
    fn damaged_checkpoints_are_refused() {
        let corrupt = decode(WRONG_CHECKSUM.as_bytes()).unwrap_err();
        assert!(
            corrupt.to_string().contains("checkpoint is corrupted"),
            "{corrupt}"
        );
        assert!(matches!(
            decode(INVALID_JSON.as_bytes()),
            Err(CheckpointError::Malformed(_))
        ));
    }

    #[test]
    fn checkpoints_are_written_as_the_kubelet_writes_them() {
        let cases = [
            (
                vec![claim("example", UID, vec![device("dev-1", None, true)])],
                SINGLE,
            ),
            (
                vec![claim(
                    "example",
                    UID,
                    vec![device(
                        "dev-1",
                        Some("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
                        true,
                    )],
                )],
                SHARE_ID,
            ),
            (
                vec![claim(
                    "example",
                    UID,
                    vec![device("dev-1", None, true), device("dev-2", None, true)],
                )],
                MULTIPLE_DEVICES,
            ),
        ];
        for (claims, expected) in cases {
            assert_eq!(
                String::from_utf8(encode(claims).unwrap()).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn a_missing_file_is_an_empty_checkpoint_and_a_stored_one_comes_back() {
        let dir = std::env::temp_dir().join(format!("v8s-dra-checkpoint-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let checkpointer = Checkpointer::new(&dir);
        assert_eq!(checkpointer.load().unwrap(), Vec::new());
        let claims = vec![claim("example", UID, vec![device("dev-1", None, true)])];
        checkpointer.store(claims.clone()).unwrap();
        assert_eq!(checkpointer.load().unwrap(), claims);
        assert_eq!(fs::read_to_string(dir.join(FILE)).unwrap(), SINGLE);

        fs::write(dir.join(FILE), WRONG_CHECKSUM).unwrap();
        assert!(checkpointer.load().is_err());
        checkpointer.set_aside();
        assert_eq!(checkpointer.load().unwrap(), Vec::new());
        assert!(dir.join("dra_manager_state.corrupt").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
