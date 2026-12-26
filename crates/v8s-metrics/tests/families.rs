//! A family that is exposed and never updated reads as "this did not happen". The test
//! goes through the sources of all crates: the compiler does not see it, because the
//! list an endpoint exposes counts as a use.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::collections::HashMap;
use std::path::{Path, PathBuf};

const KINDS: [&str; 3] = [": CounterVec<", ": GaugeVec<", ": HistogramVec<"];

/// Files of one crate: their paths and the code that is built outside the tests.
type Crate = Vec<(PathBuf, String)>;

/// `text` without what stands between `from` and `to`, both included.
fn without(text: &str, from: &str, to: &str) -> String {
    let mut parts = text.split(from);
    let mut kept = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        kept.push_str(part.split_once(to).map_or(part, |(_, rest)| rest));
    }
    kept
}

/// Drops comments, the test module at the end, and the lists of what is exposed.
fn updating_code(text: &str) -> String {
    let mut code = String::with_capacity(text.len());
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let module = |next: &&str| next.contains("mod ") && next.ends_with('{');
        if line == "#[cfg(test)]" && lines.peek().is_some_and(module) {
            break;
        }
        if !line.trim_start().starts_with("//") {
            code.push_str(line);
            code.push('\n');
        }
    }
    let code = without(&code, "Group(&[", "]");
    let code = without(&code, "for family in [", "]");
    without(&code, ".collect(&", ")")
}

fn words(code: &str) -> impl Iterator<Item = &str> {
    code.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|word| !word.is_empty())
}

/// The name of the function that `line` declares, if other code is to call it by that: the
/// methods of a trait have no visibility of their own, and the compiler sees the rest.
fn public_function(line: &str) -> Option<Option<&str>> {
    let (modifiers, rest) = line.split_once("fn ")?;
    let is_modifier = |word: &str| matches!(word, "pub" | "crate" | "super" | "async" | "const");
    let public = modifiers.trim_start().starts_with("pub");
    words(modifiers)
        .all(is_modifier)
        .then(|| words(rest).next().filter(|_| public))
}

/// The families that no code updates, or only a public function that nothing calls.
fn never_updated(crates: &[Crate]) -> (usize, Vec<String>) {
    let mut calls: HashMap<&str, i64> = HashMap::new();
    for (_, code) in crates.iter().flatten() {
        let mut before = "";
        for word in words(code) {
            *calls.entry(word).or_default() += i64::from(before != "fn");
            before = word;
        }
    }
    let updates = |code: &str, family: &str| {
        let mut called = true;
        code.lines().any(|line| {
            if let Some(function) = public_function(line) {
                called = function.is_none_or(|name| calls.get(name).is_some_and(|n| *n > 0));
            }
            let declares = line.contains(&format!("static {family}:"));
            called && !declares && words(line).any(|word| word == family)
        })
    };

    let (mut seen, mut found) = (0, Vec::new());
    for files in crates {
        for (path, code) in files {
            for line in code.lines() {
                let Some((visibility, declared)) = line.split_once("static ") else {
                    continue;
                };
                let family = KINDS.iter().find_map(|kind| declared.split_once(kind));
                let Some((family, _)) = family else {
                    continue;
                };
                seen += 1;
                let updated = if visibility.is_empty() {
                    updates(code, family)
                } else {
                    files.iter().any(|(_, code)| updates(code, family))
                };
                if !updated {
                    found.push(format!("{}: {family}", path.display()));
                }
            }
        }
    }
    (seen, found)
}

fn read(directory: &Path, files: &mut Crate) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        if path.is_dir() {
            if name != "tests" {
                read(&path, files);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") && name != "testing.rs" {
            let code = updating_code(&std::fs::read_to_string(&path).unwrap());
            files.push((path, code));
        }
    }
}

#[test]
fn every_family_is_updated_outside_the_tests() {
    let own = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut crates = Vec::new();
    for entry in std::fs::read_dir(own.parent().unwrap()).unwrap() {
        let path = entry.unwrap().path();
        if path != own && path.join("src").is_dir() {
            let mut files = Crate::new();
            read(&path.join("src"), &mut files);
            crates.push(files);
        }
    }
    let (seen, found) = never_updated(&crates);
    assert!(seen > 100, "only {seen} families were found");
    assert!(found.is_empty(), "never updated: {found:#?}");
}

#[test]
fn a_list_an_uncalled_function_and_a_test_do_not_count() {
    let source = r#"
static USED: CounterVec<0> = CounterVec::new("v8s_used");
static LISTED: CounterVec<0> = CounterVec::new("v8s_listed");
static ANSWERED: CounterVec<0> = CounterVec::new("v8s_answered");
static UNCALLED: GaugeVec<1> = GaugeVec::new("v8s_uncalled");
pub(crate) static TESTED: HistogramVec<0> = HistogramVec::new("v8s_tested");
pub static METRICS: Group = Group(&[&USED, &LISTED, &ANSWERED, &UNCALLED, &TESTED]);
pub fn used() {
    USED.get().inc();
}
pub fn uncalled() {
    UNCALLED.with(&["a"]).set(1.0);
}
impl Service for Server {
    async fn answer(&self) {
        used();
        count(&ANSWERED);
    }
}
#[cfg(test)]
mod tests {
    fn all() {
        TESTED.get().observe(1.0);
        uncalled();
    }
}
"#;
    let files = vec![(PathBuf::from("a.rs"), updating_code(source))];
    let (seen, found) = never_updated(&[files]);
    assert_eq!(seen, 5);
    assert_eq!(found, ["a.rs: LISTED", "a.rs: UNCALLED", "a.rs: TESTED"]);
}
