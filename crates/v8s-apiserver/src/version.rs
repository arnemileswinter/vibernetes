//! The `/version` document.

use std::sync::OnceLock;

use serde::Serialize;

/// The Kubernetes release whose API this server implements.
pub const KUBERNETES_VERSION: &str = "v1.38.0";

const COMMIT_VARIABLE: &str = "V8S_COMMIT";

/// The commit the binary was built from, as the build was told in `V8S_COMMIT` or else
/// as whoever packaged the binary tells the process in the variable of that name; a
/// commit of a tree with changes ends in `-dirty`.
pub fn git_commit() -> &'static str {
    static STAMPED: OnceLock<String> = OnceLock::new();
    match option_env!("V8S_COMMIT") {
        Some(commit) => commit,
        None => STAMPED.get_or_init(|| {
            let stamped = std::env::var(COMMIT_VARIABLE).ok();
            stamped
                .filter(|commit| !commit.is_empty())
                .unwrap_or_else(|| "unknown".to_owned())
        }),
    }
}

/// The release of this distribution.
pub const VERSION: &str = match option_env!("V8S_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Info {
    major: &'static str,
    minor: &'static str,
    emulation_major: &'static str,
    emulation_minor: &'static str,
    min_compatibility_major: &'static str,
    min_compatibility_minor: &'static str,
    git_version: &'static str,
    git_commit: &'static str,
    git_tree_state: &'static str,
    build_date: &'static str,
    go_version: &'static str,
    compiler: &'static str,
    platform: &'static str,
}

/// The JSON body served at `/version`, indented as upstream writes it.
pub fn document() -> String {
    let git_commit = git_commit();
    let info = Info {
        major: "1",
        minor: "38",
        emulation_major: "1",
        emulation_minor: "38",
        min_compatibility_major: "1",
        min_compatibility_minor: "37",
        git_version: KUBERNETES_VERSION,
        git_commit,
        git_tree_state: if git_commit.ends_with("-dirty") {
            "dirty"
        } else {
            "clean"
        },
        build_date: "1970-01-01T00:00:00Z",
        go_version: "",
        compiler: "rustc",
        platform: if cfg!(target_arch = "aarch64") {
            "linux/arm64"
        } else {
            "linux/amd64"
        },
    };
    #[expect(
        clippy::expect_used,
        reason = "a struct of string literals always serialises"
    )]
    serde_json::to_string_pretty(&info).expect("static version document")
}

#[cfg(test)]
mod tests {
    #[test]
    fn has_the_upstream_fields_in_order() {
        let doc = super::document();
        let keys: Vec<_> = doc
            .lines()
            .filter_map(|l| l.trim().strip_prefix('"')?.split('"').next())
            .collect();
        assert_eq!(
            keys,
            [
                "major",
                "minor",
                "emulationMajor",
                "emulationMinor",
                "minCompatibilityMajor",
                "minCompatibilityMinor",
                "gitVersion",
                "gitCommit",
                "gitTreeState",
                "buildDate",
                "goVersion",
                "compiler",
                "platform"
            ]
        );
        assert!(doc.contains("  \"gitVersion\": \"v1.38.0\",\n"));
        assert!(doc.contains(&format!("  \"gitCommit\": \"{}\",\n", super::git_commit())));
    }
}
