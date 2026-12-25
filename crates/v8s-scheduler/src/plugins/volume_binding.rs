use super::{Plugin, Rejection};

/// The state of one claim a pod mounts, as far as placement depends on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    Missing,
    Deleting,
    Unbound,
    Bound,
}

/// Volumes are not provisioned or bound here: a pod can be placed once every claim it
/// mounts is bound, and waits otherwise.
pub fn pre_filter<'a>(claims: impl IntoIterator<Item = (&'a str, Claim)>) -> Result<(), Rejection> {
    let mut unbound = false;
    for (name, claim) in claims {
        match claim {
            Claim::Missing => {
                return Err(Rejection::unresolvable(
                    Plugin::VolumeBinding,
                    format!("persistentvolumeclaim {name:?} not found"),
                ));
            }
            Claim::Deleting => {
                return Err(Rejection::unresolvable(
                    Plugin::VolumeBinding,
                    format!("persistentvolumeclaim {name:?} is being deleted"),
                ));
            }
            Claim::Unbound => unbound = true,
            Claim::Bound => {}
        }
    }
    if unbound {
        Err(Rejection::unresolvable(
            Plugin::VolumeBinding,
            "pod has unbound immediate PersistentVolumeClaims",
        ))
    } else {
        Ok(())
    }
}
