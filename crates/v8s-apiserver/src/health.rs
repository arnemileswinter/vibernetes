//! `/healthz`, `/livez` and `/readyz` with their per-check sub-paths.

use std::fmt::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::query;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    Healthz,
    Livez,
    Readyz,
}

impl Endpoint {
    pub const ALL: [Self; 3] = [Self::Healthz, Self::Livez, Self::Readyz];

    fn name(self) -> &'static str {
        match self {
            Self::Healthz => "healthz",
            Self::Livez => "livez",
            Self::Readyz => "readyz",
        }
    }
}

type Probe = Box<dyn Fn() -> Result<(), String> + Send + Sync>;

struct Check {
    name: String,
    endpoints: Vec<Endpoint>,
    probe: Probe,
}

/// A step of the server's start: done once, and then for good.
#[derive(Debug, Clone, Default)]
pub struct StartHook(Arc<AtomicBool>);

impl StartHook {
    #[must_use]
    pub fn finished() -> Self {
        let hook = Self::default();
        hook.finish();
        hook
    }

    pub fn finish(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn check(&self) -> Result<(), String> {
        if self.0.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err("not finished".to_owned())
        }
    }
}

/// What to answer for a health request.
#[derive(Debug, PartialEq, Eq)]
pub struct HealthResponse {
    pub healthy: bool,
    /// Plain text; served as `text/plain; charset=utf-8` with `nosniff`.
    pub body: String,
}

/// The named checks behind the health endpoints. Probes run on the request
/// path and must not block.
pub struct HealthChecks {
    checks: Vec<Check>,
}

impl Default for HealthChecks {
    fn default() -> Self {
        let mut checks = Self { checks: Vec::new() };
        checks.add("ping", &Endpoint::ALL, || Ok(()));
        checks
    }
}

impl HealthChecks {
    /// Registers `probe` under `name` on the given endpoints. A failing
    /// probe returns the reason, which only the check's own sub-path reveals.
    pub fn add(
        &mut self,
        name: impl Into<String>,
        endpoints: &[Endpoint],
        probe: impl Fn() -> Result<(), String> + Send + Sync + 'static,
    ) {
        self.checks.push(Check {
            name: name.into(),
            endpoints: endpoints.to_vec(),
            probe: Box::new(probe),
        });
    }

    /// Registers what upstream does in the start hooks of these names, on every endpoint.
    pub fn add_start_hooks(&mut self, names: &[&str], hook: &StartHook) {
        for name in names {
            let hook = hook.clone();
            let name = format!("poststarthook/{name}");
            self.add(name, &Endpoint::ALL, move || hook.check());
        }
    }

    /// Runs every check: its name, the endpoint it belongs to and whether it passed.
    pub fn results(&self) -> Vec<(&str, &'static str, bool)> {
        let mut results = Vec::new();
        for check in &self.checks {
            let healthy = (check.probe)().is_ok();
            for endpoint in &check.endpoints {
                results.push((&*check.name, endpoint.name(), healthy));
            }
        }
        results
    }

    /// Whether every check of `endpoint` passes.
    #[must_use]
    pub fn passes(&self, endpoint: Endpoint) -> bool {
        let mut checks = self.checks.iter();
        checks.all(|check| !check.endpoints.contains(&endpoint) || (check.probe)().is_ok())
    }

    /// Answers a GET for `path`; `None` when the path is not a health path.
    pub fn respond(&self, path: &str, query: Option<&str>) -> Option<HealthResponse> {
        let mut segments = path.strip_prefix('/')?.splitn(2, '/');
        let root = segments.next()?;
        let endpoint = Endpoint::ALL.into_iter().find(|e| e.name() == root)?;
        let checks = self
            .checks
            .iter()
            .filter(|c| c.endpoints.contains(&endpoint));
        match segments.next() {
            None => Some(Self::root(endpoint, checks, query.unwrap_or(""))),
            Some(name) => {
                let mut checks = checks;
                let check = checks.find(|c| c.name == name)?;
                Some(match (check.probe)() {
                    Ok(()) => HealthResponse {
                        healthy: true,
                        body: "ok".into(),
                    },
                    Err(reason) => HealthResponse {
                        healthy: false,
                        body: format!("internal server error: {reason}\n"),
                    },
                })
            }
        }
    }

    fn root<'a>(
        endpoint: Endpoint,
        checks: impl Iterator<Item = &'a Check>,
        query: &str,
    ) -> HealthResponse {
        let mut excluded: Vec<_> = query::values(query, "exclude").collect();
        excluded.sort();
        excluded.dedup();
        let mut unknown = excluded.clone();
        let mut output = String::new();
        let mut failed = false;
        for check in checks {
            if excluded.iter().any(|e| *e == check.name) {
                unknown.retain(|e| *e != check.name);
                let _ = writeln!(output, "[+]{} excluded: ok", check.name);
            } else if let Err(reason) = (check.probe)() {
                failed = true;
                tracing::info!(check = %check.name, endpoint = endpoint.name(), %reason, "health check failed");
                let _ = writeln!(output, "[-]{} failed: reason withheld", check.name);
            } else {
                let _ = writeln!(output, "[+]{} ok", check.name);
            }
        }
        if !unknown.is_empty() {
            let names: Vec<_> = unknown.iter().map(|n| format!("{n:?}")).collect();
            let _ = writeln!(
                output,
                "warn: some health checks cannot be excluded: no matches for {}",
                names.join(",")
            );
        }
        let name = endpoint.name();
        if failed {
            let _ = writeln!(output, "{name} check failed");
            return HealthResponse {
                healthy: false,
                body: output,
            };
        }
        if query::pairs(query).any(|(key, _)| key == "verbose") {
            let _ = writeln!(output, "{name} check passed");
            HealthResponse {
                healthy: true,
                body: output,
            }
        } else {
            HealthResponse {
                healthy: true,
                body: "ok".into(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checks(store_ok: &Arc<AtomicBool>) -> HealthChecks {
        let mut checks = HealthChecks::default();
        let ok = store_ok.clone();
        checks.add("etcd", &[Endpoint::Healthz, Endpoint::Readyz], move || {
            if ok.load(Ordering::Relaxed) {
                Ok(())
            } else {
                Err("disk is gone".into())
            }
        });
        checks
    }

    #[test]
    fn healthy() {
        let ok = Arc::new(AtomicBool::new(true));
        let checks = checks(&ok);
        for path in [
            "/healthz",
            "/livez",
            "/readyz",
            "/healthz/ping",
            "/readyz/etcd",
        ] {
            let response = checks.respond(path, None).unwrap();
            assert_eq!(
                response,
                HealthResponse {
                    healthy: true,
                    body: "ok".into()
                },
                "{path}"
            );
        }
        assert_eq!(
            checks.respond("/readyz", Some("verbose")).unwrap().body,
            "[+]ping ok\n[+]etcd ok\nreadyz check passed\n"
        );
        assert_eq!(
            checks.respond("/livez", Some("verbose=1")).unwrap().body,
            "[+]ping ok\nlivez check passed\n"
        );
    }

    #[test]
    fn failing_check_withholds_the_reason_on_the_root_path() {
        let ok = Arc::new(AtomicBool::new(false));
        let checks = checks(&ok);
        assert_eq!(
            checks.respond("/readyz", None).unwrap(),
            HealthResponse {
                healthy: false,
                body: "[+]ping ok\n[-]etcd failed: reason withheld\nreadyz check failed\n".into()
            }
        );
        assert_eq!(
            checks.respond("/healthz/etcd", None).unwrap(),
            HealthResponse {
                healthy: false,
                body: "internal server error: disk is gone\n".into()
            }
        );
        assert!(checks.respond("/livez", None).unwrap().healthy);
    }

    #[test]
    fn exclusion() {
        let ok = Arc::new(AtomicBool::new(false));
        let checks = checks(&ok);
        assert_eq!(
            checks.respond("/readyz", Some("exclude=etcd")).unwrap(),
            HealthResponse {
                healthy: true,
                body: "ok".into()
            }
        );
        assert_eq!(
            checks
                .respond(
                    "/readyz",
                    Some("verbose&exclude=etcd&exclude=nope&exclude=also")
                )
                .unwrap()
                .body,
            "[+]ping ok\n[+]etcd excluded: ok\n\
             warn: some health checks cannot be excluded: no matches for \"also\",\"nope\"\n\
             readyz check passed\n"
        );
    }

    #[test]
    fn a_start_hook_fails_until_it_is_finished() {
        let mut checks = HealthChecks::default();
        let (done, pending) = (StartHook::finished(), StartHook::default());
        checks.add_start_hooks(&["rbac/bootstrap-roles"], &done);
        checks.add_start_hooks(&["crd-informer-synced"], &pending);
        for root in ["healthz", "livez", "readyz"] {
            let answer = checks.respond(&format!("/{root}"), Some("verbose"));
            assert_eq!(
                answer.unwrap().body,
                format!(
                    "[+]ping ok\n[+]poststarthook/rbac/bootstrap-roles ok\n\
                     [-]poststarthook/crd-informer-synced failed: reason withheld\n\
                     {root} check failed\n"
                )
            );
        }
        let one = "/readyz/poststarthook/crd-informer-synced";
        assert_eq!(
            checks.respond(one, None).unwrap().body,
            "internal server error: not finished\n"
        );
        pending.finish();
        assert_eq!(checks.respond(one, None).unwrap().body, "ok");
        assert!(checks.passes(Endpoint::Livez));
    }

    #[test]
    fn other_paths_are_not_health_paths() {
        let checks = HealthChecks::default();
        for path in [
            "/",
            "/healthz/",
            "/healthz/unknown",
            "/livez/etcd",
            "/health",
            "/healthzz",
            "healthz",
        ] {
            assert_eq!(checks.respond(path, None), None, "{path}");
        }
    }
}
