//! Local persistent volumes: a directory or a block device of this node, used in place.

use std::os::fd::OwnedFd;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;

use k8s_openapi::api::core::v1::PodSecurityContext;

use super::{VolumeError, io_error};
use crate::sys;

/// Checks that the path is what the volume's mode says and gives a directory to the pod's
/// `fsGroup`.
pub(super) fn set_up(
    path: &str,
    block: bool,
    mount_options: &[String],
    security: Option<&PodSecurityContext>,
) -> Result<(), VolumeError> {
    let invalid = |why: &str| VolumeError::Claim(format!("local volume path {path} {why}"));
    let file_type = std::fs::metadata(path)
        .map_err(io_error(format!("checking local volume path {path}")))?
        .file_type();
    if block {
        if !file_type.is_block_device() {
            return Err(invalid("is not a block device"));
        }
        return Ok(());
    }
    if file_type.is_block_device() {
        return Err(invalid(
            "is a block device; this node uses local volumes with a filesystem only from a directory",
        ));
    }
    if !file_type.is_dir() {
        return Err(invalid("is not a directory"));
    }
    if !mount_options.is_empty() {
        return Err(invalid(
            "has mount options, which a directory used in place cannot take",
        ));
    }
    let dir = sys::pin_target(Path::new(path)).map_err(io_error("opening the volume"))?;
    give_to_group(&dir, security)
}

/// Gives the files to the pod's `fsGroup`, if it has one.
pub(super) fn give_to_group(
    dir: &OwnedFd,
    security: Option<&PodSecurityContext>,
) -> Result<(), VolumeError> {
    let Some(gid) = security
        .and_then(|context| context.fs_group)
        .and_then(|gid| u32::try_from(gid).ok())
    else {
        return Ok(());
    };
    let on_mismatch =
        security.and_then(|c| c.fs_group_change_policy.as_deref()) == Some("OnRootMismatch");
    if on_mismatch && sys::group_owns(dir, gid) {
        return Ok(());
    }
    if !sys::is_root() {
        return Err(VolumeError::MountUnprivileged);
    }
    sys::set_group_ownership(dir, gid, false).map_err(io_error("applying fsGroup"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_path_must_fit_the_volume_mode() {
        let dir = std::env::temp_dir().join(format!("v8s-node-local-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("file");
        std::fs::write(&file, b"").unwrap();
        let path = dir.to_str().unwrap();

        assert!(set_up(path, false, &[], None).is_ok());
        assert!(set_up(path, true, &[], None).is_err());
        assert!(set_up(file.to_str().unwrap(), false, &[], None).is_err());
        assert!(set_up(path, false, &["noatime".to_owned()], None).is_err());
        assert!(set_up(dir.join("missing").to_str().unwrap(), false, &[], None).is_err());

        let own_group = PodSecurityContext {
            fs_group: Some(i64::from(rustix::process::getegid().as_raw())),
            fs_group_change_policy: Some("OnRootMismatch".to_owned()),
            ..PodSecurityContext::default()
        };
        // An unprivileged agent can only confirm ownership that is already right.
        if !sys::is_root() {
            assert!(set_up(path, false, &[], Some(&own_group)).is_err());
            sys::set_group_ownership(
                &sys::pin(&dir).unwrap(),
                own_group.fs_group.unwrap().try_into().unwrap(),
                false,
            )
            .unwrap();
        }
        assert!(set_up(path, false, &[], Some(&own_group)).is_ok());

        // The directory has the group and not the link to it.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(set_up(link.to_str().unwrap(), false, &[], Some(&own_group)).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_directory_behind_a_link_is_given_to_the_group() {
        // Any group will do where the agent may give files away.
        if !sys::is_root() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("v8s-node-local-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("disk")).unwrap();
        std::fs::write(dir.join("disk/file"), b"").unwrap();
        std::os::unix::fs::symlink("disk", dir.join("volume")).unwrap();
        let group = PodSecurityContext {
            fs_group: Some(4242),
            ..PodSecurityContext::default()
        };
        let path = dir.join("volume");
        set_up(path.to_str().unwrap(), false, &[], Some(&group)).unwrap();
        for given in ["disk", "disk/file"] {
            let metadata = std::fs::symlink_metadata(dir.join(given)).unwrap();
            assert_eq!(
                std::os::unix::fs::MetadataExt::gid(&metadata),
                4242,
                "{given}"
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
