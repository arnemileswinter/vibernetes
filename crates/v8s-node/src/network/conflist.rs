use std::fs;
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, symlink};
use std::path::Path;

use serde_json::{Value, json};

use super::cidr::{Cidr, Family};

pub(crate) const FILE_NAME: &str = "10-vibernetes.conflist";
const NETWORK_NAME: &str = "vibernetes";
const LINK: &str = "ptp";
const ADDRESSES: &str = "host-local";
const LIMITS: &str = "bandwidth";
/// The plugins the configuration names.
pub(crate) const PLUGINS: [&str; 3] = [LINK, ADDRESSES, LIMITS];

/// The CNI network of this node: every pod gets a routed point-to-point link and an address
/// from the node's pod CIDR. The runtime adds the loopback interface itself, and hands the
/// limits of the `kubernetes.io/ingress-bandwidth` and `egress-bandwidth` annotations to the
/// `bandwidth` plugin.
pub(crate) struct Conflist<'a> {
    pub pod_cidrs: &'a [Cidr],
    pub cluster_cidrs: &'a [Cidr],
    pub mtu: u32,
    /// Where `host-local` records the addresses in use. On a filesystem that is empty after
    /// boot, as no sandbox survives a boot.
    pub ipam_dir: &'a Path,
}

impl Conflist<'_> {
    pub(crate) fn render(&self) -> String {
        let ranges: Vec<Value> = self
            .pod_cidrs
            .iter()
            .map(|cidr| json!([{ "subnet": cidr.to_string() }]))
            .collect();
        let has = |family| self.pod_cidrs.iter().any(|cidr| cidr.family() == family);
        let mut routes: Vec<Value> = self
            .cluster_cidrs
            .iter()
            .filter(|cidr| has(cidr.family()))
            .map(|cidr| json!({ "dst": cidr.to_string() }))
            .collect();
        if has(Family::V4) {
            routes.push(json!({ "dst": "0.0.0.0/0" }));
        }
        if has(Family::V6) {
            routes.push(json!({ "dst": "::/0" }));
        }
        let document = json!({
            "cniVersion": "1.0.0",
            "name": NETWORK_NAME,
            "plugins": [{
                "type": LINK,
                "mtu": self.mtu,
                "ipMasq": false,
                "ipam": {
                    "type": ADDRESSES,
                    "dataDir": self.ipam_dir,
                    "ranges": ranges,
                    "routes": routes,
                },
            }, {
                "type": LIMITS,
                "capabilities": { "bandwidth": true },
            }],
        });
        let mut text = serde_json::to_string_pretty(&document).unwrap_or_default();
        text.push('\n');
        text
    }
}

/// Whether `host-local` gave `address` to the sandbox for this network: then the node's own
/// configuration made the sandbox's link.
pub(crate) fn is_leased_to(ipam_dir: &Path, address: &IpAddr, sandbox_id: &str) -> bool {
    let lease = ipam_dir.join(NETWORK_NAME).join(address.to_string());
    // The sandbox, and on the next line the interface in it.
    fs::read_to_string(lease).is_ok_and(|lease| lease.lines().next() == Some(sandbox_id))
}

/// Has `host-local` note the address it gave out last in each of `ranges` in `position_dir`.
/// After a boot the leases are gone, but the next address is still the one behind that: the
/// addresses from before the boot, which other nodes may still take for those of their pods
/// of then, come last.
pub(crate) fn keep_position(ipam_dir: &Path, position_dir: &Path, ranges: usize) -> io::Result<()> {
    let leases = ipam_dir.join(NETWORK_NAME);
    fs::create_dir_all(&leases)?;
    fs::create_dir_all(position_dir)?;
    for range in 0..ranges {
        let file = format!("last_reserved_ip.{range}");
        let (kept, noted) = (position_dir.join(&file), leases.join(&file));
        if fs::symlink_metadata(&noted).is_ok_and(|noted| noted.is_file()) {
            fs::copy(&noted, &kept)?;
            fs::remove_file(&noted)?;
        }
        // The plugin writes and reads through the link.
        match symlink(kept, noted) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

/// Puts `content` at `dir/FILE_NAME` unless it is there already. The runtime sees either
/// the old file or the new one, never a part. Returns whether the file changed.
pub(crate) fn write(dir: &Path, content: &str) -> io::Result<bool> {
    let path = dir.join(FILE_NAME);
    if fs::read_to_string(&path).is_ok_and(|current| current == content) {
        return Ok(false);
    }
    fs::create_dir_all(dir)?;
    // Not a name the runtime loads.
    let staging = dir.join(format!(".{FILE_NAME}.tmp"));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&staging)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    fs::rename(&staging, &path)?;
    fs::File::open(dir)?.sync_all()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn cidrs(texts: &[&str]) -> Vec<Cidr> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    #[test]
    fn renders_ptp_with_host_local() {
        let pod = cidrs(&["10.42.3.0/24"]);
        let cluster = cidrs(&["10.42.0.0/16"]);
        let conflist = Conflist {
            pod_cidrs: &pod,
            cluster_cidrs: &cluster,
            mtu: 1440,
            ipam_dir: Path::new("/run/vibernetes/cni/networks"),
        };
        assert_eq!(
            conflist.render(),
            r#"{
  "cniVersion": "1.0.0",
  "name": "vibernetes",
  "plugins": [
    {
      "ipMasq": false,
      "ipam": {
        "dataDir": "/run/vibernetes/cni/networks",
        "ranges": [
          [
            {
              "subnet": "10.42.3.0/24"
            }
          ]
        ],
        "routes": [
          {
            "dst": "10.42.0.0/16"
          },
          {
            "dst": "0.0.0.0/0"
          }
        ],
        "type": "host-local"
      },
      "mtu": 1440,
      "type": "ptp"
    },
    {
      "capabilities": {
        "bandwidth": true
      },
      "type": "bandwidth"
    }
  ]
}
"#
        );
    }

    #[test]
    fn dual_stack_adds_a_range_and_routes_per_family() {
        let pod = cidrs(&["10.42.3.0/24", "fd00:42:0:3::/64"]);
        let cluster = cidrs(&["10.42.0.0/16", "fd00:42::/48"]);
        let conflist = Conflist {
            pod_cidrs: &pod,
            cluster_cidrs: &cluster,
            mtu: 1420,
            ipam_dir: Path::new("/run/x"),
        };
        let value: Value = serde_json::from_str(&conflist.render()).unwrap();
        let ipam = &value["plugins"][0]["ipam"];
        assert_eq!(
            ipam["ranges"],
            json!([[{"subnet": "10.42.3.0/24"}], [{"subnet": "fd00:42:0:3::/64"}]])
        );
        assert_eq!(
            ipam["routes"],
            json!([
                {"dst": "10.42.0.0/16"}, {"dst": "fd00:42::/48"},
                {"dst": "0.0.0.0/0"}, {"dst": "::/0"}
            ])
        );
    }

    #[test]
    fn single_family_node_gets_no_routes_of_the_other_family() {
        let pod = cidrs(&["10.42.3.0/24"]);
        let cluster = cidrs(&["10.42.0.0/16", "fd00:42::/48"]);
        let conflist = Conflist {
            pod_cidrs: &pod,
            cluster_cidrs: &cluster,
            mtu: 1420,
            ipam_dir: Path::new("/run/x"),
        };
        let value: Value = serde_json::from_str(&conflist.render()).unwrap();
        assert_eq!(
            value["plugins"][0]["ipam"]["routes"],
            json!([{"dst": "10.42.0.0/16"}, {"dst": "0.0.0.0/0"}])
        );
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("v8s-conflist-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn writes_once_and_leaves_nothing_else_behind() {
        let base = temp("write");
        let dir = base.join("cni/net.d");
        assert!(write(&dir, "one\n").unwrap());
        assert!(!write(&dir, "one\n").unwrap());
        assert!(write(&dir, "two\n").unwrap());
        assert_eq!(fs::read_to_string(dir.join(FILE_NAME)).unwrap(), "two\n");
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [FILE_NAME]);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn the_position_of_the_plugin_outlives_its_leases() {
        let dir = std::env::temp_dir().join(format!("v8s-position-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (ipam, kept) = (dir.join("run/networks"), dir.join("lib/addresses"));
        let last = ipam.join("vibernetes/last_reserved_ip.1");
        for before in [None, Some("fd00::7")] {
            keep_position(&ipam, &kept, 2).unwrap();
            keep_position(&ipam, &kept, 2).unwrap();
            assert_eq!(fs::read_to_string(&last).ok().as_deref(), before);
            fs::write(&last, "fd00::7").unwrap();
            fs::remove_dir_all(&ipam).unwrap();
        }
        assert_eq!(fs::read_dir(&kept).unwrap().count(), 1);

        // One that the plugin made before there was a link is taken over.
        fs::create_dir_all(last.parent().unwrap()).unwrap();
        fs::write(&last, "fd00::9").unwrap();
        keep_position(&ipam, &kept, 2).unwrap();
        assert!(last.is_symlink());
        assert_eq!(fs::read_to_string(&last).unwrap(), "fd00::9");
        fs::remove_dir_all(&dir).unwrap();
    }
}
