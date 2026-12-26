//! The switches that leave a part of the pod network to a program the operator installs.

use std::fmt;

use v8s_node::network::Provider;

use crate::Error;
use crate::exit;
use crate::flags::{Flag, FlagError};

const POD_NETWORK: &str = "disable-pod-network";
const POLICY: &str = "disable-network-policy";
const PROXY: &str = "disable-service-proxy";

pub const USAGE: &str = "\
Pod network:
  --disable-pod-network      leave links, mesh and host ports of Pods to a CNI plugin you
                             install; needs --disable-network-policy
  --disable-network-policy   enforce no NetworkPolicy
  --disable-service-proxy    program no Services
  All three have to be the same on every server and agent.";

/// What is turned off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Disabled {
    pub pod_network: bool,
    pub policy: bool,
    pub service_proxy: bool,
}

impl Disabled {
    pub const FLAGS: &[&str] = &[POD_NETWORK, POLICY, PROXY];

    /// Takes one of the flags [`Self::FLAGS`] names.
    pub fn take<I: Iterator<Item = String>>(&mut self, flag: Flag<'_, I>) -> Result<(), FlagError> {
        match flag.name() {
            POD_NETWORK => self.pod_network = flag.switch()?,
            POLICY => self.policy = flag.switch()?,
            PROXY => self.service_proxy = flag.switch()?,
            _ => return Err(flag.unknown()),
        }
        Ok(())
    }

    /// Who has the pod network.
    ///
    /// # Errors
    /// When network policies would be the node's over links that are not.
    pub fn provider(self) -> Result<Provider, Error> {
        match (self.pod_network, self.policy) {
            (false, false) => Ok(Provider::Node),
            (false, true) => Ok(Provider::NodeWithoutPolicies),
            (true, true) => Ok(Provider::Foreign),
            (true, false) => Err(exit::unusable(
                "--disable-pod-network needs --disable-network-policy: what the links of \
                 another CNI plugin carry may pass by the rules this node enforces network \
                 policies with, and the policies would look enforced and not be. Let the \
                 plugin enforce them",
            )),
        }
    }
}

/// The names of the flags given, or `none`.
impl fmt::Display for Disabled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let given = [
            (self.pod_network, POD_NETWORK),
            (self.policy, POLICY),
            (self.service_proxy, PROXY),
        ];
        let given: Vec<&str> = given
            .into_iter()
            .filter_map(|(on, name)| on.then_some(name))
            .collect();
        f.write_str(&if given.is_empty() {
            "none".to_owned()
        } else {
            given.join(",")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policies_of_the_node_are_refused_over_links_of_others() {
        let provider = |pod_network, policy| {
            Disabled {
                pod_network,
                policy,
                service_proxy: false,
            }
            .provider()
            .map_err(|error| error.to_string())
        };
        assert_eq!(provider(false, false), Ok(Provider::Node));
        assert_eq!(provider(false, true), Ok(Provider::NodeWithoutPolicies));
        assert_eq!(provider(true, true), Ok(Provider::Foreign));
        let refused = provider(true, false).unwrap_err();
        assert!(
            refused.contains("needs --disable-network-policy"),
            "{refused}"
        );
    }
}
