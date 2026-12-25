//! Environment files: `KEY='value'` lines in a strict subset of shell syntax, read from a
//! volume of the pod.

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum EnvFileError {
    #[error("invalid environment variable format at line {0}: missing '='")]
    MissingEquals(usize),
    #[error("invalid environment variable format at line {0}: empty variable name")]
    EmptyName(usize),
    #[error(
        "invalid environment variable format at line {0}: whitespace before '=' is not allowed"
    )]
    WhitespaceBeforeEquals(usize),
    #[error(
        "invalid environment variable format at line {0}: unexpected content after whitespace following '='"
    )]
    ContentAfterBlank(usize),
    #[error(
        "invalid environment variable format at line {0}: value must be enclosed in single quotes"
    )]
    Unquoted(usize),
    #[error(
        "invalid environment variable format at line {0}: unexpected content after closing quote"
    )]
    ContentAfterQuote(usize),
    #[error("invalid environment variable format starting at line {0}: unclosed single quote")]
    Unclosed(usize),
}

fn trim_blanks_start(text: &str) -> &str {
    text.trim_start_matches([' ', '\t'])
}

/// The value of `key` in the file `content`; `None` when the file does not set it. The
/// file is checked only as far as it has to be read.
pub(crate) fn lookup(content: &str, key: &str) -> Result<Option<String>, EnvFileError> {
    let mut lines = content.lines().enumerate().map(|(i, line)| (i + 1, line));
    while let Some((number, line)) = lines.next() {
        let line = trim_blanks_start(line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name_part, value_part) = line
            .split_once('=')
            .ok_or(EnvFileError::MissingEquals(number))?;
        let name = name_part.trim_end_matches([' ', '\t']);
        if name.is_empty() {
            return Err(EnvFileError::EmptyName(number));
        }
        if name != name_part {
            return Err(EnvFileError::WhitespaceBeforeEquals(number));
        }
        let after_blanks = trim_blanks_start(value_part);
        if after_blanks != value_part {
            if !after_blanks.is_empty() && !after_blanks.starts_with('#') {
                return Err(EnvFileError::ContentAfterBlank(number));
            }
            if name == key {
                return Ok(Some(String::new()));
            }
            continue;
        }
        let Some(mut rest) = value_part.strip_prefix('\'') else {
            return Err(EnvFileError::Unquoted(number));
        };
        let mut value = String::new();
        let mut current = number;
        loop {
            if let Some((quoted, after)) = rest.split_once('\'') {
                value.push_str(quoted);
                let trimmed = trim_blanks_start(after);
                // Without a blank before it, `#` belongs to the word and is no comment.
                let comment = trimmed != after && trimmed.starts_with('#');
                if !trimmed.is_empty() && !comment {
                    return Err(EnvFileError::ContentAfterQuote(current));
                }
                break;
            }
            value.push_str(rest);
            value.push('\n');
            (current, rest) = lines.next().ok_or(EnvFileError::Unclosed(number))?;
        }
        if name == key {
            return Ok(Some(value));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_found_literally() {
        let file =
            "# comment\n\n  A='1'\nB='two words' # trailing\nC=''\nD= # empty\nF='it''s'\nE=\n";
        assert_eq!(lookup(file, "A"), Ok(Some("1".to_owned())));
        assert_eq!(lookup(file, "B"), Ok(Some("two words".to_owned())));
        assert_eq!(lookup(file, "C"), Ok(Some(String::new())));
        assert_eq!(lookup(file, "D"), Ok(Some(String::new())));
        assert_eq!(
            lookup("A='$HOME \\n \"x\"'", "A"),
            Ok(Some("$HOME \\n \"x\"".to_owned()))
        );
        assert_eq!(lookup("A='1'\nB='2'", "MISSING"), Ok(None));
        assert_eq!(lookup("", "A"), Ok(None));
        // The file is read only up to the key.
        assert_eq!(lookup("A='1'\nbroken", "A"), Ok(Some("1".to_owned())));
        assert_eq!(lookup(file, "F"), Err(EnvFileError::ContentAfterQuote(7)));
        assert_eq!(lookup("E=\n", "E"), Err(EnvFileError::Unquoted(1)));
    }

    #[test]
    fn values_span_lines() {
        let file = "A='line one\n  line two\n'\nB='x'";
        assert_eq!(
            lookup(file, "A"),
            Ok(Some("line one\n  line two\n".to_owned()))
        );
        assert_eq!(lookup(file, "B"), Ok(Some("x".to_owned())));
        assert_eq!(
            lookup("A='1'\nB='open\nmore", "B"),
            Err(EnvFileError::Unclosed(2))
        );
    }

    #[test]
    fn malformed_lines_are_errors() {
        for (file, error) in [
            ("A", EnvFileError::MissingEquals(1)),
            ("='x'", EnvFileError::EmptyName(1)),
            ("A ='x'", EnvFileError::WhitespaceBeforeEquals(1)),
            ("A= 'x'", EnvFileError::ContentAfterBlank(1)),
            ("A=x", EnvFileError::Unquoted(1)),
            ("A=\"x\"", EnvFileError::Unquoted(1)),
            ("A='x'y", EnvFileError::ContentAfterQuote(1)),
            ("A='x'#y", EnvFileError::ContentAfterQuote(1)),
            ("\n\nA='x' y", EnvFileError::ContentAfterQuote(3)),
            ("A='x\ny' z", EnvFileError::ContentAfterQuote(2)),
        ] {
            assert_eq!(lookup(file, "Z"), Err(error), "{file:?}");
        }
    }
}
