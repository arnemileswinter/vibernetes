//! The kubelet's flags that describe one node, under the kubelet's names, and k3s' names
//! for the labels, the taints and the external addresses.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use v8s_api::meta::validation::{is_label_value, is_qualified_name};
use v8s_api::quantity::Quantity;

use crate::Config;
use crate::config::Taint;
use crate::eviction::EvictionFlags;
use crate::pod::credential_provider::parse_duration;
use crate::pod::security::validate_sysctl_patterns;

/// The labels of the reserved namespaces a kubelet may set on its own node, which are
/// also those it keeps current on a node that exists.
pub(crate) const KUBELET_LABELS: [&str; 6] = [
    "kubernetes.io/arch",
    "kubernetes.io/hostname",
    "kubernetes.io/os",
    "node.kubernetes.io/instance-type",
    "topology.kubernetes.io/region",
    "topology.kubernetes.io/zone",
];
const KUBELET_LABEL_NAMESPACES: [&str; 2] = ["kubelet.kubernetes.io", "node.kubernetes.io"];

/// What the flags say about the node; [`NodeFlags::apply`] puts it in a [`Config`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeFlags {
    labels: BTreeMap<String, String>,
    taints: Vec<Taint>,
    external_ips: Vec<IpAddr>,
    max_pods: Option<u32>,
    pod_pids_limit: Option<i64>,
    allowed_unsafe_sysctls: Vec<String>,
    eviction: EvictionFlags,
    image_gc_high_percent: Option<u8>,
    image_gc_low_percent: Option<u8>,
    image_minimum_gc_age: Option<Duration>,
    image_maximum_gc_age: Option<Duration>,
    container_log_max_size_bytes: Option<u64>,
    container_log_max_files: Option<u32>,
    shutdown_grace_period: Option<Duration>,
    shutdown_grace_period_critical_pods: Option<Duration>,
}

fn items(text: &str) -> impl Iterator<Item = &str> {
    text.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
}

fn within(namespace: &str, domain: &str) -> bool {
    namespace
        .strip_suffix(domain)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

fn label(text: &str) -> Result<(String, String), String> {
    let (key, value) = text.split_once('=').unwrap_or((text, ""));
    let (key, value) = (key.trim(), value.trim());
    let namespace = key.split_once('/').map_or("", |(namespace, _)| namespace);
    let reserved = within(namespace, "kubernetes.io") || within(namespace, "k8s.io");
    let allowed = KUBELET_LABELS.contains(&key)
        || KUBELET_LABEL_NAMESPACES
            .iter()
            .any(|allowed| within(namespace, allowed));
    if reserved && !allowed {
        return Err(format!(
            "unknown 'kubernetes.io' or 'k8s.io' label {key}: a label in the 'kubernetes.io' \
             namespace must begin with an allowed prefix ({}) or be in the specifically allowed \
             set ({})",
            KUBELET_LABEL_NAMESPACES.join(", "),
            KUBELET_LABELS.join(", ")
        ));
    }
    let mut errors = is_qualified_name(key);
    errors.extend(is_label_value(value));
    if errors.is_empty() {
        Ok((key.to_owned(), value.to_owned()))
    } else {
        Err(format!("invalid node label {text}: {}", errors.join(", ")))
    }
}

fn taint(text: &str) -> Result<Taint, String> {
    let invalid = |why: &str| format!("invalid taint spec: {text}{why}");
    let (pair, effect) = text
        .split_once(':')
        .ok_or_else(|| invalid(", expect <key>=<value>:<effect>"))?;
    if !matches!(effect, "NoSchedule" | "PreferNoSchedule" | "NoExecute") {
        return Err(format!(
            "invalid taint effect: {effect}, unsupported taint effect"
        ));
    }
    let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
    let mut errors = is_qualified_name(key);
    errors.extend(is_label_value(value));
    if !errors.is_empty() {
        return Err(invalid(&format!(", {}", errors.join("; "))));
    }
    Ok(Taint {
        key: key.to_owned(),
        value: value.to_owned(),
        effect: effect.to_owned(),
    })
}

fn external_ip(text: &str) -> Result<IpAddr, String> {
    let ip: IpAddr = text.parse().map_err(|error| format!("{text:?}: {error}"))?;
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return Err(format!("{ip} is no address others reach this node at"));
    }
    Ok(ip)
}

fn number<T: std::str::FromStr<Err: std::fmt::Display>>(text: &str) -> Result<T, String> {
    text.parse().map_err(|error: T::Err| error.to_string())
}

fn percent(text: &str) -> Result<u8, String> {
    number::<u8>(text)
        .ok()
        .filter(|percent| *percent <= 100)
        .ok_or_else(|| "must be between 0 and 100, inclusive".to_owned())
}

fn duration(text: &str) -> Result<Duration, String> {
    parse_duration(text).ok_or_else(|| "expect a duration such as 30s or 1h30m".to_owned())
}

fn shutdown_period(text: &str) -> Result<Duration, String> {
    let period = duration(text)?;
    if period.is_zero() || period >= Duration::from_secs(1) {
        Ok(period)
    } else {
        Err("must be either zero or otherwise >= 1 sec".to_owned())
    }
}

impl NodeFlags {
    /// The flags [`Self::set`] takes, without their dashes.
    pub const FLAGS: [&'static str; 22] = [
        "node-label",
        "node-labels",
        "node-taint",
        "register-with-taints",
        "node-external-ip",
        "max-pods",
        "pod-max-pids",
        "allowed-unsafe-sysctls",
        "eviction-hard",
        "eviction-soft",
        "eviction-soft-grace-period",
        "eviction-minimum-reclaim",
        "eviction-pressure-transition-period",
        "eviction-max-pod-grace-period",
        "image-gc-high-threshold",
        "image-gc-low-threshold",
        "minimum-image-ttl-duration",
        "maximum-image-ttl-duration",
        "container-log-max-size",
        "container-log-max-files",
        "shutdown-grace-period",
        "shutdown-grace-period-critical-pods",
    ];

    /// Takes one of [`Self::FLAGS`]. Lists grow with every flag, single values are
    /// replaced.
    ///
    /// # Errors
    /// With upstream's words where the kubelet refuses the value too.
    pub fn set(&mut self, name: &str, value: &str) -> Result<(), String> {
        match name {
            "node-label" | "node-labels" => {
                for item in items(value) {
                    let (key, value) = label(item)?;
                    self.labels.insert(key, value);
                }
            }
            "node-taint" | "register-with-taints" => {
                for item in items(value) {
                    let taint = taint(item)?;
                    let same = |t: &Taint| t.key == taint.key && t.effect == taint.effect;
                    if self.taints.iter().any(same) {
                        return Err(format!(
                            "duplicated taints with the same key and effect: {item}"
                        ));
                    }
                    self.taints.push(taint);
                }
            }
            "node-external-ip" => {
                for item in items(value) {
                    let ip = external_ip(item)?;
                    if self.external_ips.contains(&ip) {
                        return Err(format!("{ip} is given twice"));
                    }
                    self.external_ips.push(ip);
                }
            }
            "max-pods" => self.max_pods = Some(number(value)?),
            "pod-max-pids" => self.pod_pids_limit = Some(number(value)?),
            "allowed-unsafe-sysctls" => {
                let patterns: Vec<String> = items(value).map(str::to_owned).collect();
                validate_sysctl_patterns(&patterns).map_err(|error| error.to_string())?;
                self.allowed_unsafe_sysctls.extend(patterns);
            }
            "image-gc-high-threshold" => self.image_gc_high_percent = Some(percent(value)?),
            "image-gc-low-threshold" => self.image_gc_low_percent = Some(percent(value)?),
            "minimum-image-ttl-duration" => self.image_minimum_gc_age = Some(duration(value)?),
            "maximum-image-ttl-duration" => self.image_maximum_gc_age = Some(duration(value)?),
            "container-log-max-size" => {
                let size: Quantity = number(value)?;
                let size = u64::try_from(size.value()).ok().filter(|size| *size > 0);
                self.container_log_max_size_bytes = Some(size.ok_or("invalid max log size")?);
            }
            "container-log-max-files" => {
                let files: u32 = number(value)?;
                if files <= 1 {
                    return Err("must be greater than 1".to_owned());
                }
                self.container_log_max_files = Some(files);
            }
            "shutdown-grace-period" => self.shutdown_grace_period = Some(shutdown_period(value)?),
            "shutdown-grace-period-critical-pods" => {
                self.shutdown_grace_period_critical_pods = Some(shutdown_period(value)?);
            }
            name => return self.eviction.set(name, value),
        }
        Ok(())
    }

    /// The addresses the machine is reached at from outside the cluster.
    #[must_use]
    pub fn external_ips(&self) -> &[IpAddr] {
        &self.external_ips
    }

    /// Puts what was given into `config` and leaves the rest of it as it is.
    ///
    /// # Errors
    /// For values that do not go together.
    pub fn apply(&self, config: &mut Config) -> Result<(), String> {
        fn put<T: Copy>(given: Option<T>, field: &mut T) {
            if let Some(value) = given {
                *field = value;
            }
        }
        config.node_labels.extend(self.labels.clone());
        config
            .register_with_taints
            .extend(self.taints.iter().cloned());
        config.node_external_ips.extend(&self.external_ips);
        put(self.max_pods, &mut config.max_pods);
        if let Some(limit) = self.pod_pids_limit {
            config.pod_pids_limit = Some(limit).filter(|limit| *limit > 0);
        }
        config
            .allowed_unsafe_sysctls
            .extend(self.allowed_unsafe_sysctls.iter().cloned());
        config.eviction = self.eviction.config()?;
        put(
            self.image_gc_high_percent,
            &mut config.image_gc_high_percent,
        );
        put(self.image_gc_low_percent, &mut config.image_gc_low_percent);
        put(self.image_minimum_gc_age, &mut config.image_minimum_gc_age);
        if let Some(age) = self.image_maximum_gc_age {
            config.image_maximum_gc_age = Some(age).filter(|age| !age.is_zero());
        }
        put(
            self.container_log_max_size_bytes,
            &mut config.container_log_max_size_bytes,
        );
        put(
            self.container_log_max_files,
            &mut config.container_log_max_files,
        );
        put(
            self.shutdown_grace_period,
            &mut config.shutdown_grace_period,
        );
        put(
            self.shutdown_grace_period_critical_pods,
            &mut config.shutdown_grace_period_critical_pods,
        );
        if config.image_gc_low_percent >= config.image_gc_high_percent {
            return Err(format!(
                "--image-gc-low-threshold {} must be less than --image-gc-high-threshold {}",
                config.image_gc_low_percent, config.image_gc_high_percent
            ));
        }
        if let Some(maximum) = config.image_maximum_gc_age
            && maximum <= config.image_minimum_gc_age
        {
            return Err(format!(
                "--maximum-image-ttl-duration {maximum:?} must be greater than \
                 --minimum-image-ttl-duration {:?}",
                config.image_minimum_gc_age
            ));
        }
        if config.shutdown_grace_period_critical_pods > config.shutdown_grace_period {
            return Err(format!(
                "--shutdown-grace-period-critical-pods {:?} must be <= --shutdown-grace-period \
                 {:?}",
                config.shutdown_grace_period_critical_pods, config.shutdown_grace_period
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(flags: &[(&str, &str)]) -> Result<Config, String> {
        let mut read = NodeFlags::default();
        for (name, value) in flags {
            assert!(NodeFlags::FLAGS.contains(name), "{name}");
            read.set(name, value)?;
        }
        let mut config = Config::new("n1", vec!["192.168.1.7".parse().unwrap()]);
        read.apply(&mut config)?;
        Ok(config)
    }

    #[test]
    fn without_flags_the_configuration_stays() {
        let default = Config::new("n1", vec!["192.168.1.7".parse().unwrap()]);
        assert_eq!(read(&[]).unwrap(), default);
    }

    #[test]
    fn labels_and_taints_add_up() {
        let config = read(&[
            ("node-label", "disk=ssd"),
            ("node-label", "topology.kubernetes.io/zone=a"),
            ("node-labels", "node.kubernetes.io/pool=x,empty="),
            ("node-taint", "dedicated=db:NoSchedule"),
            (
                "register-with-taints",
                "dedicated=db:NoExecute,quiet:PreferNoSchedule",
            ),
            ("node-external-ip", "203.0.113.7,2001:db8::7"),
        ])
        .unwrap();
        let labels: Vec<_> = config
            .node_labels
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        assert_eq!(
            labels,
            [
                "disk=ssd",
                "empty=",
                "node.kubernetes.io/pool=x",
                "topology.kubernetes.io/zone=a"
            ]
        );
        assert_eq!(config.register_with_taints.len(), 3);
        assert_eq!(config.register_with_taints[2].key, "quiet");
        assert_eq!(config.node_external_ips.len(), 2);
    }

    #[test]
    fn external_addresses_add_up_in_the_order_given_and_none_twice() {
        let config = read(&[
            ("node-external-ip", "203.0.113.7, 2001:db8::7"),
            ("node-external-ip", "198.51.100.7"),
        ])
        .unwrap();
        let given: Vec<String> = config
            .node_external_ips
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(given, ["203.0.113.7", "2001:db8::7", "198.51.100.7"]);

        let twice = read(&[
            ("node-external-ip", "2001:db8::7"),
            ("node-external-ip", "2001:db8:0::7"),
        ])
        .unwrap_err();
        assert_eq!(twice, "2001:db8::7 is given twice");
        let name = read(&[("node-external-ip", "node.example.org")]).unwrap_err();
        assert!(name.contains("node.example.org"), "{name}");
        let loopback = read(&[("node-external-ip", "::1")]).unwrap_err();
        assert_eq!(loopback, "::1 is no address others reach this node at");
    }

    #[test]
    fn a_node_does_not_label_itself_with_what_others_rely_on() {
        for label in [
            "node-role.kubernetes.io/control-plane=",
            "node-restriction.kubernetes.io/tier=1",
            "beta.kubernetes.io/instance-type=big",
            "failure-domain.beta.kubernetes.io/zone=a",
            "x.k8s.io/a=b",
            "-bad=x",
            "ok=not ok",
        ] {
            assert!(read(&[("node-label", label)]).is_err(), "{label}");
        }
    }

    #[test]
    fn limits_are_read_as_the_kubelet_reads_them() {
        let config = read(&[
            ("max-pods", "200"),
            ("pod-max-pids", "1024"),
            ("allowed-unsafe-sysctls", "kernel.msg*,net.core.somaxconn"),
            ("image-gc-high-threshold", "70"),
            ("image-gc-low-threshold", "60"),
            ("minimum-image-ttl-duration", "5m"),
            ("maximum-image-ttl-duration", "168h"),
            ("container-log-max-size", "50Mi"),
            ("container-log-max-files", "3"),
            ("shutdown-grace-period", "45s"),
            ("shutdown-grace-period-critical-pods", "15s"),
            ("eviction-hard", "memory.available<200Mi"),
        ])
        .unwrap();
        assert_eq!(config.max_pods, 200);
        assert_eq!(config.pod_pids_limit, Some(1024));
        assert_eq!(config.allowed_unsafe_sysctls.len(), 2);
        assert_eq!(
            config.image_maximum_gc_age,
            Some(Duration::from_secs(604_800))
        );
        assert_eq!(config.container_log_max_size_bytes, 50 << 20);
        assert_eq!(config.shutdown_grace_period, Duration::from_secs(45));
        assert_eq!(config.eviction.thresholds.len(), 1);
        assert_eq!(
            read(&[("pod-max-pids", "-1")]).unwrap().pod_pids_limit,
            None
        );
    }

    #[test]
    fn mistakes_are_refused() {
        for (name, value) in [
            ("node-taint", "key"),
            ("node-taint", "key=value:Never"),
            ("node-taint", "a=1:NoSchedule,a=2:NoSchedule"),
            ("node-external-ip", "127.0.0.1"),
            ("node-external-ip", "here"),
            ("node-external-ip", "0.0.0.0"),
            ("node-external-ip", "ff02::1"),
            ("node-external-ip", "203.0.113.7/32"),
            ("node-external-ip", "203.0.113.7,203.0.113.7"),
            ("max-pods", "-1"),
            ("allowed-unsafe-sysctls", "vm.*"),
            ("image-gc-high-threshold", "101"),
            ("image-gc-high-threshold", "80"),
            ("maximum-image-ttl-duration", "1m"),
            ("container-log-max-size", "0"),
            ("container-log-max-files", "1"),
            ("shutdown-grace-period", "5ms"),
            ("shutdown-grace-period", "5s"),
        ] {
            assert!(read(&[(name, value)]).is_err(), "--{name}={value}");
        }
    }
}
