//! The built-in plugins in the order upstream runs them, and the choice among them.

use std::sync::Arc;

use tracing::warn;
use v8s_api::ident::GroupVersionResource;

use super::manifests::Directory;
use super::policy::manifest_directory;
use super::webhook::{Configurations, WebhookConfiguration};
use super::webhook_client::{Client, Endpoint, Kubeconfigs, WebhookUsers};
use super::{
    AdmissionConfiguration, AlwaysDeny, AlwaysPullImages, CertificateApproval, CertificateSigning,
    CertificateSubjectRestriction, Chain, ClusterTrustBundleAttest, ConfigurationError,
    DefaultIngressClass, DefaultStorageClass, DefaultTolerationSeconds, DenyServiceExternalIPs,
    Dialer, EventRateLimit, EventRateLimitConfiguration, ExtendedResourceToleration,
    ImagePolicyWebhook, ImagePolicyWebhookConfiguration, LimitPodHardAntiAffinityTopology,
    LimitRanger, MutatingAdmissionPolicy, MutatingAdmissionWebhook, NamespaceAutoProvision,
    NamespaceExists, NamespaceLifecycle, NodeDeclaredFeatureValidator, NodeRestriction,
    OwnerReferencesPermissionEnforcement, PersistentVolumeClaimResize, PodNodeSelector,
    PodNodeSelectorConfiguration, PodResizeValidator, PodSecurity, PodSecurityConfiguration,
    PodTolerationRestriction, PodTolerationRestrictionConfiguration, PodTopologyLabels, Priority,
    QuotaEvaluator, ResourceQuota, ResourceQuotaConfiguration, RuntimeClass, ServiceAccount, Step,
    StorageObjectInUseProtection, TaintNodesByCondition, ValidatingAdmissionPolicy,
    ValidatingAdmissionWebhook, mutating_admission_webhook, validating_admission_webhook,
};
use crate::authz::Authorizer;
use crate::registry::Registry;

/// What the built-in plugins need from the rest of the server.
pub struct Dependencies {
    /// Completes and checks what the operator's files hold.
    pub registry: Registry,
    pub authorizer: Arc<dyn Authorizer>,
    pub quota: Arc<dyn QuotaEvaluator>,
    /// Connects to admission webhooks.
    pub dialer: Arc<dyn Dialer>,
    /// Reads what the configuration says of webhooks.
    pub kubeconfigs: Arc<dyn Kubeconfigs>,
    /// What the operator set for single plugins.
    pub configuration: AdmissionConfiguration,
    pub default_tolerations: DefaultTolerationSeconds,
    pub selection: PluginSelection,
}

/// The plugins the operator named. The others run or not by default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginSelection {
    pub enable: Vec<String>,
    pub disable: Vec<String>,
}

impl PluginSelection {
    fn check(&self) -> Result<(), ConfigurationError> {
        for (flag, names) in [("enable", &self.enable), ("disable", &self.disable)] {
            for name in names {
                if !BUILTINS.iter().any(|builtin| builtin.name == name) {
                    return Err(ConfigurationError::UnknownPlugin {
                        flag,
                        plugin: name.clone(),
                    });
                }
            }
        }
        let mut both: Vec<&str> = self
            .enable
            .iter()
            .filter(|name| self.disable.contains(name))
            .map(String::as_str)
            .collect();
        both.sort_unstable();
        both.dedup();
        if both.is_empty() {
            Ok(())
        } else {
            Err(ConfigurationError::Overlap(both.join(",")))
        }
    }

    fn selects(&self, builtin: &Builtin) -> bool {
        let named = |names: &[String]| names.iter().any(|name| name == builtin.name);
        match builtin.unnamed {
            Unnamed::Guards | Unnamed::Runs => !named(&self.disable),
            Unnamed::Rests => named(&self.enable),
        }
    }
}

/// What becomes of a plugin nobody named.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unnamed {
    /// It runs, and the cluster is less safe without it.
    Guards,
    Runs,
    Rests,
}
use Unnamed::{Guards, Rests, Runs};

/// What plugins are made from.
struct Parts {
    registry: Registry,
    authorizer: Arc<dyn Authorizer>,
    quota: Arc<dyn QuotaEvaluator>,
    webhooks: Arc<Client>,
    kubeconfigs: Arc<dyn Kubeconfigs>,
    configuration: AdmissionConfiguration,
    default_tolerations: DefaultTolerationSeconds,
}

impl Parts {
    /// What the webhook plugin `plugin` calls: the webhooks of `resource`.
    fn webhook_configurations(
        &mut self,
        plugin: &'static str,
        resource: GroupVersionResource,
    ) -> Result<Configurations, ConfigurationError> {
        let (registry, kubeconfigs) = (&self.registry, &self.kubeconfigs);
        let refused = invalid(plugin);
        let settings = self
            .configuration
            .take(plugin, WebhookConfiguration::from_value)?
            .unwrap_or_default();
        let users = match settings.kubeconfig() {
            Some(path) => kubeconfigs.users(path).map_err(&refused)?,
            None => WebhookUsers::default(),
        };
        Configurations::new(resource, &settings, users, registry).map_err(&refused)
    }

    /// The directory with the manifests of the policy plugin `plugin`.
    fn policy_manifests(
        &mut self,
        plugin: &'static str,
        kind: &str,
    ) -> Result<Option<Directory>, ConfigurationError> {
        let registry = &self.registry;
        let directory = self
            .configuration
            .take(plugin, |value| manifest_directory(value, kind, registry))?;
        Ok(directory.flatten())
    }
}

/// Says of a reason that it is about the configuration of `plugin`.
fn invalid(plugin: &'static str) -> impl Fn(String) -> ConfigurationError {
    move |reason| ConfigurationError::Plugin {
        plugin: plugin.to_owned(),
        reason,
    }
}

type Make = fn(&mut Parts) -> Result<Step, ConfigurationError>;

struct Builtin {
    name: &'static str,
    unnamed: Unnamed,
    /// None for a plugin that decides nothing.
    make: Option<Make>,
}

const fn plugin(name: &'static str, unnamed: Unnamed, make: Make) -> Builtin {
    Builtin {
        name,
        unnamed,
        make: Some(make),
    }
}

/// A name upstream knows whose plugin, there too, decides nothing: `AlwaysAdmit` by
/// design, the others behind feature gates that are off by default.
const fn idle(name: &'static str, unnamed: Unnamed) -> Builtin {
    Builtin {
        name,
        unnamed,
        make: None,
    }
}

static BUILTINS: [Builtin; 40] = [
    idle("AlwaysAdmit", Rests),
    plugin("NamespaceAutoProvision", Rests, |_| {
        Ok(Step::asynchronous(NamespaceAutoProvision))
    }),
    plugin("NamespaceLifecycle", Guards, |_| {
        Ok(Step::sync(NamespaceLifecycle))
    }),
    plugin("NamespaceExists", Rests, |_| {
        Ok(Step::sync(NamespaceExists))
    }),
    plugin("LimitPodHardAntiAffinityTopology", Rests, |_| {
        Ok(Step::sync(LimitPodHardAntiAffinityTopology))
    }),
    plugin("LimitRanger", Guards, |_| Ok(Step::sync(LimitRanger))),
    plugin("ServiceAccount", Guards, |_| Ok(Step::sync(ServiceAccount))),
    plugin("NodeRestriction", Guards, |parts| {
        Ok(Step::sync(NodeRestriction::new(parts.authorizer.clone())))
    }),
    plugin("TaintNodesByCondition", Runs, |_| {
        Ok(Step::sync(TaintNodesByCondition))
    }),
    plugin("AlwaysPullImages", Rests, |_| {
        Ok(Step::sync(AlwaysPullImages))
    }),
    plugin("ImagePolicyWebhook", Rests, |parts| {
        let kubeconfigs = &parts.kubeconfigs;
        let (configuration, endpoint) = parts
            .configuration
            .take("ImagePolicyWebhook", |value| {
                let configuration = ImagePolicyWebhookConfiguration::from_value(value)?;
                let backend = kubeconfigs.backend(configuration.kubeconfig())?;
                Ok((configuration, Endpoint::of(backend)?))
            })?
            .ok_or(ConfigurationError::Missing("ImagePolicyWebhook"))?;
        Ok(Step::asynchronous(ImagePolicyWebhook::new(
            configuration,
            endpoint,
            parts.webhooks.clone(),
        )))
    }),
    plugin("PodSecurity", Guards, |parts| {
        let configuration = parts
            .configuration
            .take("PodSecurity", PodSecurityConfiguration::from_value)?
            .unwrap_or_default();
        Ok(Step::sync(PodSecurity::new(configuration)))
    }),
    plugin("PodNodeSelector", Rests, |parts| {
        let configuration = parts
            .configuration
            .take("PodNodeSelector", PodNodeSelectorConfiguration::from_value)?
            .unwrap_or_default();
        Ok(Step::sync(PodNodeSelector::new(configuration)))
    }),
    plugin("Priority", Runs, |_| Ok(Step::sync(Priority))),
    plugin("DefaultTolerationSeconds", Runs, |parts| {
        Ok(Step::sync(parts.default_tolerations))
    }),
    plugin("PodTolerationRestriction", Rests, |parts| {
        let configuration = parts
            .configuration
            .take(
                "PodTolerationRestriction",
                PodTolerationRestrictionConfiguration::from_value,
            )?
            .unwrap_or_default();
        Ok(Step::sync(PodTolerationRestriction::new(configuration)))
    }),
    plugin("EventRateLimit", Rests, |parts| {
        let configuration = parts
            .configuration
            .take("EventRateLimit", EventRateLimitConfiguration::from_value)?
            .ok_or(ConfigurationError::Missing("EventRateLimit"))?;
        Ok(Step::sync(EventRateLimit::new(configuration)))
    }),
    plugin("ExtendedResourceToleration", Rests, |_| {
        Ok(Step::sync(ExtendedResourceToleration))
    }),
    plugin("DefaultStorageClass", Runs, |_| {
        Ok(Step::sync(DefaultStorageClass))
    }),
    plugin("StorageObjectInUseProtection", Runs, |_| {
        Ok(Step::sync(StorageObjectInUseProtection))
    }),
    idle("PodGroupProtection", Runs),
    plugin("OwnerReferencesPermissionEnforcement", Guards, |parts| {
        Ok(Step::sync(OwnerReferencesPermissionEnforcement::new(
            parts.authorizer.clone(),
        )))
    }),
    plugin("PersistentVolumeClaimResize", Runs, |_| {
        Ok(Step::sync(PersistentVolumeClaimResize))
    }),
    plugin("RuntimeClass", Runs, |_| Ok(Step::sync(RuntimeClass))),
    plugin("CertificateApproval", Guards, |parts| {
        Ok(Step::sync(CertificateApproval::new(
            parts.authorizer.clone(),
        )))
    }),
    plugin("CertificateSigning", Guards, |parts| {
        Ok(Step::sync(CertificateSigning::new(
            parts.authorizer.clone(),
        )))
    }),
    plugin("ClusterTrustBundleAttest", Guards, |parts| {
        Ok(Step::sync(ClusterTrustBundleAttest::new(
            parts.authorizer.clone(),
        )))
    }),
    plugin("CertificateSubjectRestriction", Guards, |_| {
        Ok(Step::sync(CertificateSubjectRestriction))
    }),
    plugin("DefaultIngressClass", Runs, |_| {
        Ok(Step::sync(DefaultIngressClass))
    }),
    plugin("DenyServiceExternalIPs", Guards, |_| {
        Ok(Step::sync(DenyServiceExternalIPs))
    }),
    plugin("PodTopologyLabels", Runs, |_| {
        Ok(Step::sync(PodTopologyLabels))
    }),
    plugin("NodeDeclaredFeatureValidator", Runs, |_| {
        Ok(Step::sync(NodeDeclaredFeatureValidator))
    }),
    plugin("PodResizeValidator", Runs, |_| {
        Ok(Step::sync(PodResizeValidator))
    }),
    plugin("MutatingAdmissionPolicy", Guards, |parts| {
        const NAME: &str = "MutatingAdmissionPolicy";
        let manifests = parts.policy_manifests(NAME, "MutatingAdmissionPolicyConfiguration")?;
        MutatingAdmissionPolicy::new(parts.authorizer.clone(), manifests)
            .map(Step::asynchronous)
            .map_err(invalid(NAME))
    }),
    plugin("MutatingAdmissionWebhook", Guards, |parts| {
        let configurations = parts.webhook_configurations(
            "MutatingAdmissionWebhook",
            mutating_admission_webhook::CONFIGURATIONS,
        )?;
        Ok(Step::asynchronous(MutatingAdmissionWebhook::new(
            parts.webhooks.clone(),
            parts.authorizer.clone(),
            configurations,
        )))
    }),
    plugin("ValidatingAdmissionPolicy", Guards, |parts| {
        const NAME: &str = "ValidatingAdmissionPolicy";
        let manifests = parts.policy_manifests(NAME, "ValidatingAdmissionPolicyConfiguration")?;
        ValidatingAdmissionPolicy::new(parts.authorizer.clone(), manifests)
            .map(Step::asynchronous)
            .map_err(invalid(NAME))
    }),
    idle("AuthorizationConditionsEnforcer", Runs),
    plugin("ValidatingAdmissionWebhook", Guards, |parts| {
        let configurations = parts.webhook_configurations(
            "ValidatingAdmissionWebhook",
            validating_admission_webhook::CONFIGURATIONS,
        )?;
        Ok(Step::asynchronous(ValidatingAdmissionWebhook::new(
            parts.webhooks.clone(),
            parts.authorizer.clone(),
            configurations,
        )))
    }),
    plugin("ResourceQuota", Guards, |parts| {
        let configuration = parts
            .configuration
            .take("ResourceQuota", ResourceQuotaConfiguration::from_value)?
            .unwrap_or_default();
        Ok(Step::asynchronous(ResourceQuota::new(
            parts.quota.clone(),
            configuration,
        )))
    }),
    plugin("AlwaysDeny", Rests, |_| Ok(Step::sync(AlwaysDeny))),
];

impl Chain {
    /// The selected built-in plugins. The mutating phase and the validating phase both
    /// walk upstream's order.
    ///
    /// # Errors
    /// When the selection names no built-in plugin or contradicts itself, or a plugin
    /// cannot be made from what the configuration holds for it.
    pub fn standard(dependencies: Dependencies) -> Result<Self, ConfigurationError> {
        let Dependencies {
            registry,
            authorizer,
            quota,
            dialer,
            kubeconfigs,
            configuration,
            default_tolerations,
            selection,
        } = dependencies;
        selection.check()?;
        let mut parts = Parts {
            registry,
            authorizer,
            quota,
            webhooks: Arc::new(Client::new(dialer)),
            kubeconfigs,
            configuration,
            default_tolerations,
        };
        let mut steps = Vec::with_capacity(BUILTINS.len());
        for builtin in &BUILTINS {
            let selected = selection.selects(builtin);
            if !selected && builtin.unnamed == Guards {
                warn!(
                    plugin = builtin.name,
                    "an admission plugin that protects the cluster is disabled"
                );
            }
            if let Some(make) = builtin.make.filter(|_| selected) {
                steps.push(make(&mut parts)?);
            }
        }
        for plugin in parts.configuration.remaining() {
            warn!(
                plugin,
                "the configuration of this admission plugin has no effect"
            );
        }
        Ok(Self::new(steps))
    }
}
