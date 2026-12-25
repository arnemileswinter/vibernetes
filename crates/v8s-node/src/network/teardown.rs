//! Taking the pod network off a machine: what the node put into the kernel and onto
//! the disk for it. Every step stands for itself, and none minds that an earlier
//! teardown already did it.

use std::io;

use super::netlink::RouteSocket;
use super::nft::{MESH_INTERFACE, Nft, NftCommand};
use super::{NetworkConfig, conflist, nft, policy};

/// The nftables tables of the node, the policy engine and the service proxy.
fn tables() -> [String; 5] {
    [
        format!("ip {}", nft::TABLE),
        format!("ip6 {}", nft::TABLE),
        policy::TABLE.to_owned(),
        format!("ip {}", v8s_proxy::TABLE),
        format!("ip6 {}", v8s_proxy::TABLE),
    ]
}

/// The transaction that leaves no `table`, whether there was one or not.
fn delete_table(table: &str) -> String {
    format!("add table {table}\ndelete table {table}\n")
}

fn remove_mesh_link() -> io::Result<()> {
    let mut routes = RouteSocket::open()?;
    for link in routes.links()? {
        if link.name == MESH_INTERFACE {
            routes.delete_link(link.index)?;
        }
    }
    Ok(())
}

fn absent(removed: io::Result<()>) -> io::Result<()> {
    match removed {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Removes the node's tables, the mesh interface, the CNI configuration and the
/// record of pod addresses. The links of pods are not touched: they go with their
/// sandboxes. Returns what could not be done.
pub async fn teardown(config: &NetworkConfig) -> Vec<String> {
    let mut failures = Vec::new();
    for table in tables() {
        if let Err(error) = NftCommand.apply(&delete_table(&table)).await {
            failures.push(format!("deleting the nftables table {table}: {error}"));
        }
    }
    if let Err(error) = remove_mesh_link() {
        failures.push(format!("deleting the interface {MESH_INTERFACE}: {error}"));
    }
    let conflist = config.cni_conf_dir.join(conflist::FILE_NAME);
    if let Err(error) = absent(std::fs::remove_file(&conflist)) {
        failures.push(format!("removing {}: {error}", conflist.display()));
    }
    if let Err(error) = absent(std::fs::remove_dir_all(&config.ipam_dir)) {
        failures.push(format!("removing {}: {error}", config.ipam_dir.display()));
    }
    failures
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_table_of_the_node_is_deleted_whether_it_is_there_or_not() {
        assert_eq!(
            tables(),
            [
                "ip v8s-node",
                "ip6 v8s-node",
                "inet v8s-policy",
                "ip v8s-proxy",
                "ip6 v8s-proxy"
            ]
        );
        assert_eq!(
            delete_table("ip v8s-node"),
            "add table ip v8s-node\ndelete table ip v8s-node\n"
        );
        assert!(absent(Err(io::Error::from(io::ErrorKind::NotFound))).is_ok());
        assert!(absent(Err(io::Error::from(io::ErrorKind::PermissionDenied))).is_err());
    }
}
