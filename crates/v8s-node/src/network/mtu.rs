use super::cidr::Family;

/// The smallest MTU an IPv6 link may have, and the smallest the pod network accepts.
const MIN_MTU: u32 = 1280;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum MtuError {
    #[error(
        "MTU {underlay} of the node's network leaves {tunnel} inside the tunnel, less than {MIN_MTU}"
    )]
    UnderlayTooSmall { underlay: u32, tunnel: u32 },
    #[error("configured pod MTU {0} is outside {MIN_MTU} to 65535")]
    OverrideOutOfRange(u32),
}

/// Bytes WireGuard adds to a packet: outer IP header, UDP header, its own header and tag.
pub(crate) const fn wireguard_overhead(underlay: Family) -> u32 {
    match underlay {
        Family::V4 => 20 + 8 + 32,
        Family::V6 => 40 + 8 + 32,
    }
}

/// The MTU of the tunnel interface and of every pod interface. Pods get the tunnel MTU
/// also on a node without peers, so that it never changes under running pods.
pub(crate) fn pod_mtu(
    underlay_mtu: u32,
    underlay: Family,
    configured: Option<u32>,
) -> Result<u32, MtuError> {
    if let Some(mtu) = configured {
        return if (MIN_MTU..=65535).contains(&mtu) {
            Ok(mtu)
        } else {
            Err(MtuError::OverrideOutOfRange(mtu))
        };
    }
    let tunnel = underlay_mtu.saturating_sub(wireguard_overhead(underlay));
    if tunnel < MIN_MTU {
        return Err(MtuError::UnderlayTooSmall {
            underlay: underlay_mtu,
            tunnel,
        });
    }
    Ok(tunnel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subtracts_the_tunnel_overhead() {
        assert_eq!(pod_mtu(1500, Family::V4, None), Ok(1440));
        assert_eq!(pod_mtu(1500, Family::V6, None), Ok(1420));
        assert_eq!(pod_mtu(9000, Family::V4, None), Ok(8940));
        assert_eq!(pod_mtu(1340, Family::V4, None), Ok(1280));
        assert_eq!(pod_mtu(1360, Family::V6, None), Ok(1280));
    }

    #[test]
    fn refuses_what_cannot_carry_pods() {
        assert_eq!(
            pod_mtu(1339, Family::V4, None),
            Err(MtuError::UnderlayTooSmall {
                underlay: 1339,
                tunnel: 1279
            })
        );
        assert!(pod_mtu(0, Family::V6, None).is_err());
    }

    #[test]
    fn override_wins_within_bounds() {
        assert_eq!(pod_mtu(1500, Family::V4, Some(1380)), Ok(1380));
        assert_eq!(pod_mtu(100, Family::V4, Some(1280)), Ok(1280));
        assert_eq!(
            pod_mtu(1500, Family::V4, Some(1279)),
            Err(MtuError::OverrideOutOfRange(1279))
        );
        assert_eq!(
            pod_mtu(1500, Family::V4, Some(70000)),
            Err(MtuError::OverrideOutOfRange(70000))
        );
    }
}
