//! `/statusz` and `/flagz`: what a component is and how it was started, as text for
//! people, or as an object of `config.k8s.io` for a program that asks for one.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::time::Time;

const GROUP: &str = "config.k8s.io";
const NOTICE: &str = "Warning: This endpoint is not meant to be machine parseable, has no formatting compatibility guarantees and is for debugging purposes only.";
/// What the field for the Go version holds: there is none.
const GO_VERSION: &str = "none: built with Rust";
const TEXT: &str = "text/plain; charset=utf-8";
const JSON: &str = "application/json";

/// The component the pages are about.
#[derive(Debug, Clone, Copy)]
pub struct Component {
    pub name: &'static str,
    /// The Kubernetes release it implements: `v1.38.0`.
    pub version: &'static str,
    /// The first segments of the paths it serves, sorted.
    pub paths: &'static [&'static str],
}

/// The answer to a request for one of the pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub code: u16,
    pub content_type: &'static str,
    pub body: String,
    /// What the client is to be warned of.
    pub warning: Option<String>,
}

impl Page {
    fn text(body: String) -> Self {
        Self {
            code: 200,
            content_type: TEXT,
            body,
            warning: None,
        }
    }

    fn not_acceptable(kind: &str) -> Self {
        Self {
            code: 406,
            ..Self::text(format!(
                "only text/plain and application/json;g={GROUP};v=v1beta1;as={kind} are served\n"
            ))
        }
    }

    fn object(version: &str, page: &str, body: &Value) -> Self {
        let warning = (version == "v1alpha1").then(|| {
            format!(
                "This version of the {page} endpoint is deprecated. Please use a newer version."
            )
        });
        Self {
            content_type: JSON,
            warning,
            ..Self::text(body.to_string())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Text,
    /// An object of this version of the group.
    Object(&'static str),
}

/// What the `Accept` header asks for of a page whose objects are of `kind`; `None`
/// when it is nothing the page has.
fn shape(accept: Option<&str>, kind: &str) -> Option<Shape> {
    let Some(accept) = accept.map(str::trim).filter(|accept| !accept.is_empty()) else {
        return Some(Shape::Text);
    };
    for clause in accept.split(',') {
        let mut parts = clause.split(';').map(str::trim);
        match parts.next().unwrap_or_default() {
            "text/plain" | "text/*" | "*/*" => return Some(Shape::Text),
            "application/json" => {
                let (mut group, mut version, mut object) = (None, None, None);
                for part in parts {
                    match part.split_once('=') {
                        Some(("g", value)) => group = Some(value),
                        Some(("v", value)) => version = Some(value),
                        Some(("as", value)) => object = Some(value),
                        _ => {}
                    }
                }
                if group == Some(GROUP) && object == Some(kind) {
                    match version {
                        Some("v1beta1") => return Some(Shape::Object("v1beta1")),
                        Some("v1alpha1") => return Some(Shape::Object("v1alpha1")),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// `at` as `Fri Dec 25 10:11:12 UTC 2026`.
fn unix_date(at: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let day = usize::try_from(at.div_euclid(86_400).rem_euclid(7)).unwrap_or_default();
    let stamp = Time::from_unix(at).to_string();
    let (date, time) = stamp.split_once('T').unwrap_or_default();
    let mut date = date.split('-');
    let year = date.next().unwrap_or_default();
    let mut number = || {
        let part = date.next().and_then(|part| part.parse::<usize>().ok());
        part.unwrap_or(1)
    };
    let month = MONTHS.get(number() - 1).copied().unwrap_or_default();
    let day_of_month = number();
    let time = time.trim_end_matches('Z');
    format!("{} {month} {day_of_month:>2} {time} UTC {year}", DAYS[day])
}

impl Component {
    /// `/statusz` for the process that runs since `started`.
    #[must_use]
    pub fn statusz(&self, started: SystemTime, accept: Option<&str>) -> Page {
        let Some(shape) = shape(accept, "Statusz") else {
            return Page::not_acceptable("Statusz");
        };
        let up = started.elapsed().unwrap_or_default().as_secs();
        let start = started.duration_since(UNIX_EPOCH).unwrap_or_default();
        let start = i64::try_from(start.as_secs()).unwrap_or_default();
        let binary = self.version.trim_start_matches('v');
        let emulation = binary.rsplit_once('.').map_or(binary, |(minor, _)| minor);
        match shape {
            Shape::Text => Page::text(format!(
                "\n{} statusz\n{NOTICE}\n\nStarted: {}\nUp: {} hr {:02} min {:02} sec\nGo version: {GO_VERSION}\nBinary version: {binary}\nEmulation version: {emulation}\nPaths: {}\n",
                self.name,
                unix_date(start),
                up / 3600,
                (up / 60) % 60,
                up % 60,
                self.paths.join(" "),
            )),
            Shape::Object(version) => Page::object(
                version,
                "statusz",
                &json!({
                    "kind": "Statusz",
                    "apiVersion": format!("{GROUP}/{version}"),
                    "metadata": {"name": self.name},
                    "startTime": Time::from_unix(start).to_string(),
                    "uptimeSeconds": up,
                    "goVersion": GO_VERSION,
                    "binaryVersion": binary,
                    "emulationVersion": emulation,
                    "paths": self.paths,
                }),
            ),
        }
    }

    /// `/flagz` for a process that was started with `flags`.
    #[must_use]
    pub fn flagz(&self, flags: &BTreeMap<String, String>, accept: Option<&str>) -> Page {
        let Some(shape) = shape(accept, "Flagz") else {
            return Page::not_acceptable("Flagz");
        };
        match shape {
            Shape::Text => {
                let mut page = format!(
                    "\n{} flagz\n{NOTICE}\nNote: This shows command-line flag values (or defaults if unset), not the effective runtime configuration. Values set via configuration files are not reflected here; where available, /configz reports the resolved configuration.\n",
                    self.name
                );
                for (name, value) in flags {
                    let _ = writeln!(page, "{name}={value}");
                }
                Page::text(page)
            }
            Shape::Object(version) => Page::object(
                version,
                "flagz",
                &json!({
                    "kind": "Flagz",
                    "apiVersion": format!("{GROUP}/{version}"),
                    "metadata": {"name": self.name},
                    "flags": flags,
                }),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_accept_header_chooses_text_or_an_object() {
        assert_eq!(shape(None, "Statusz"), Some(Shape::Text));
        assert_eq!(shape(Some(" "), "Statusz"), Some(Shape::Text));
        assert_eq!(shape(Some("*/*"), "Statusz"), Some(Shape::Text));
        assert_eq!(
            shape(
                Some("application/json;v=v1beta1;g=config.k8s.io;as=Statusz"),
                "Statusz"
            ),
            Some(Shape::Object("v1beta1"))
        );
        assert_eq!(
            shape(
                Some("application/yaml, application/json; as=Flagz; g=config.k8s.io; v=v1alpha1"),
                "Flagz"
            ),
            Some(Shape::Object("v1alpha1"))
        );
        assert_eq!(shape(Some("application/json"), "Statusz"), None);
        assert_eq!(
            shape(
                Some("application/json;v=v1beta1;g=config.k8s.io;as=Flagz"),
                "Statusz"
            ),
            None
        );
    }

    #[test]
    fn a_date_is_written_as_the_unix_command_does() {
        assert_eq!(unix_date(0), "Thu Jan  1 00:00:00 UTC 1970");
        assert_eq!(unix_date(1_798_193_472), "Fri Dec 25 10:11:12 UTC 2026");
        assert_eq!(unix_date(1_709_164_800), "Thu Feb 29 00:00:00 UTC 2024");
    }

    #[test]
    fn an_old_version_is_served_with_a_warning() {
        let component = Component {
            name: "apiserver",
            version: "v1.38.0",
            paths: &["/livez"],
        };
        let flags = BTreeMap::from([("bind-address".to_owned(), "::".to_owned())]);
        let accept = "application/json;v=v1alpha1;g=config.k8s.io;as=Flagz";
        let page = component.flagz(&flags, Some(accept));
        assert_eq!((page.code, page.content_type), (200, JSON));
        assert!(
            page.warning
                .unwrap()
                .contains("flagz endpoint is deprecated")
        );
        let object: Value = serde_json::from_str(&page.body).unwrap();
        assert_eq!(object["flags"]["bind-address"], "::");
        assert_eq!(object["metadata"]["name"], "apiserver");

        let page = component.statusz(SystemTime::now(), Some("application/json"));
        assert_eq!((page.code, page.warning), (406, None));
        let page = component.statusz(SystemTime::now(), None);
        assert!(
            page.body
                .contains("\nEmulation version: 1.38\nPaths: /livez\n")
        );
    }
}
