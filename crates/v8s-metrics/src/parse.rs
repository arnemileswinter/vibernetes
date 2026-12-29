use std::borrow::Cow;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq)]
pub struct Sample<'a> {
    pub name: &'a str,
    pub labels: Vec<(&'a str, Cow<'a, str>)>,
    pub value: f64,
    pub timestamp_ms: Option<i64>,
}

impl Sample<'_> {
    pub fn label(&self, name: &str) -> Option<&str> {
        self.labels
            .iter()
            .find(|(have, _)| *have == name)
            .map(|(_, value)| &**value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {reason}")]
pub struct ParseError {
    pub line: usize,
    pub reason: &'static str,
}

/// The samples of a document in the Prometheus text format 0.0.4. Comments are skipped.
pub fn parse(text: &str) -> impl Iterator<Item = Result<Sample<'_>, ParseError>> {
    text.lines().enumerate().filter_map(|(index, line)| {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        Some(sample(line).map_err(|reason| ParseError {
            line: index + 1,
            reason,
        }))
    })
}

fn sample(line: &str) -> Result<Sample<'_>, &'static str> {
    let name_end = line
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
        .ok_or("no value")?;
    let (name, mut rest) = line.split_at(name_end);
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
        return Err("invalid metric name");
    }
    rest = rest.trim_start();
    let mut labels = Vec::new();
    if let Some(inner) = rest.strip_prefix('{') {
        rest = inner.trim_start();
        loop {
            if let Some(after) = rest.strip_prefix('}') {
                rest = after;
                break;
            }
            let (label, after) = rest.split_once('=').ok_or("label without value")?;
            let label = label.trim();
            if label.is_empty()
                || label.starts_with(|c: char| c.is_ascii_digit())
                || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return Err("invalid label name");
            }
            let after = after
                .trim_start()
                .strip_prefix('"')
                .ok_or("label value is not quoted")?;
            let (value, after) = quoted(after)?;
            labels.push((label, value));
            rest = after.trim_start();
            if let Some(after) = rest.strip_prefix(',') {
                rest = after.trim_start();
            } else if !rest.starts_with('}') {
                return Err("labels are not closed");
            }
        }
    }
    let mut fields = rest.split_ascii_whitespace();
    let value = fields.next().ok_or("no value")?;
    let value = match value {
        "+Inf" | "Inf" => f64::INFINITY,
        "-Inf" => f64::NEG_INFINITY,
        "NaN" => f64::NAN,
        number => number.parse().map_err(|_| "invalid value")?,
    };
    let timestamp_ms = fields
        .next()
        .map(|t| t.parse().map_err(|_| "invalid timestamp"))
        .transpose()?;
    if fields.next().is_some() {
        return Err("text after the timestamp");
    }
    Ok(Sample {
        name,
        labels,
        value,
        timestamp_ms,
    })
}

// The value up to its closing quote, and what follows the quote.
fn quoted(text: &str) -> Result<(Cow<'_, str>, &str), &'static str> {
    let mut unescaped: Option<String> = None;
    let mut chars = text.char_indices();
    while let Some((index, c)) = chars.next() {
        match c {
            '"' => {
                let value = unescaped.map_or(Cow::Borrowed(&text[..index]), Cow::Owned);
                return Ok((value, &text[index + 1..]));
            }
            '\\' => {
                let out = unescaped.get_or_insert_with(|| text[..index].to_owned());
                match chars.next() {
                    Some((_, 'n')) => out.push('\n'),
                    Some((_, '\\')) => out.push('\\'),
                    Some((_, '"')) => out.push('"'),
                    _ => return Err("invalid escape"),
                }
            }
            c => {
                if let Some(out) = &mut unescaped {
                    out.push(c);
                }
            }
        }
    }
    Err("label value is not closed")
}

/// Checks a document against a list of the families it must hold, one per line as
/// `name label,label`: the lines whose family is absent or carries other labels. A
/// histogram is listed by its family name. Lines starting with `#` are comments.
pub fn missing(document: &str, expected: &str) -> Vec<String> {
    let samples: Vec<Sample<'_>> = parse(document).filter_map(Result::ok).collect();
    let wanted = expected
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    wanted
        .filter(|line| {
            let (name, labels) = line.split_once(' ').unwrap_or((*line, ""));
            let labels: BTreeSet<&str> = labels
                .split(',')
                .filter(|label| !label.is_empty())
                .collect();
            let bucket = format!("{name}_bucket");
            !samples.iter().any(|sample| {
                let have: BTreeSet<&str> = sample.labels.iter().map(|(label, _)| *label).collect();
                if sample.name == name {
                    have == labels
                } else {
                    sample.name == bucket
                        && have
                            .iter()
                            .copied()
                            .filter(|label| *label != "le")
                            .eq(labels.iter().copied())
                }
            })
        })
        .map(str::to_owned)
        .collect()
}

/// What a scraper refuses in a document: the series that occur more than once, each as
/// its name and labels, and the families declared more than once, as `# TYPE <name>` or
/// `# HELP <name>`. Lines that do not parse are skipped.
pub fn duplicates(document: &str) -> Vec<String> {
    let declared = document.lines().filter_map(|line| {
        let line = line.trim();
        let kind = ["# TYPE ", "# HELP "]
            .into_iter()
            .find(|kind| line.starts_with(kind))?;
        let name = line[kind.len()..].split(' ').next()?;
        Some(format!("{kind}{name}"))
    });
    let series = parse(document).filter_map(Result::ok).map(|sample| {
        let mut labels: Vec<String> = sample
            .labels
            .iter()
            .map(|(name, value)| format!("{name}={value:?}"))
            .collect();
        labels.sort_unstable();
        format!("{}{{{}}}", sample.name, labels.join(","))
    });
    let mut seen = BTreeSet::new();
    let mut twice = BTreeSet::new();
    for entry in declared.chain(series) {
        if !seen.insert(entry.clone()) {
            twice.insert(entry);
        }
    }
    twice.into_iter().collect()
}
