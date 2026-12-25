//! URLs and `find`/`findAll` after the examples in upstream's `urls.go` and
//! `regex.go`; optionals after cel-go's `cel/optional_test.go`.

mod common;

use common::{all_errors, all_true};

const TRUE: &[&str] = &[
    "url('https://user:pass@example.com:80/path?query=val#fragment').getScheme() == 'https'",
    "url('https://example.com:80/').getHost() == 'example.com:80'",
    "url('https://example.com/').getHost() == 'example.com'",
    "url('https://[::1]:80/').getHost() == '[::1]:80'",
    "url('https://[::1]/').getHost() == '[::1]'",
    "url('/path').getHost() == ''",
    "url('https://example.com:80/').getHostname() == 'example.com'",
    "url('https://127.0.0.1:80/').getHostname() == '127.0.0.1'",
    "url('https://[::1]:80/').getHostname() == '::1'",
    "url('/path').getHostname() == ''",
    "url('https://example.com:80/').getPort() == '80'",
    "url('https://example.com/').getPort() == ''",
    "url('/path').getPort() == ''",
    "url('https://example.com/path').getEscapedPath() == '/path'",
    "url('https://example.com/path with spaces/').getEscapedPath() == '/path%20with%20spaces/'",
    "url('https://example.com').getEscapedPath() == ''",
    "url('https://example.com/path?k1=a&k2=b&k2=c').getQuery() == {'k1': ['a'], 'k2': ['b', 'c']}",
    "url('https://example.com/path?key with spaces=value with spaces').getQuery() == {'key with spaces': ['value with spaces']}",
    "url('https://example.com/path?a=b%20c&d=e+f').getQuery() == {'a': ['b c'], 'd': ['e f']}",
    "url('https://example.com/path?').getQuery() == {}",
    "url('https://example.com/path').getQuery() == {}",
    "url('/path?k=v').getQuery() == {'k': ['v']}",
    "url('HTTPS://example.com/#frag').getScheme() == 'https'",
    "url('https://example.com/a#frag').getEscapedPath() == '/a'",
    "isURL('https://user:pass@example.com:80/path?query=val#fragment')",
    "isURL('/absolute-path')",
    "isURL('mailto:someone@example.com')",
    "!isURL('../relative-path')",
    "!isURL('')",
    "!isURL('example.com')",
    "!isURL('https://a b.example/')",
    "!isURL('https://example.com:port/')",
    "type(url('/a')) == kubernetes.URL",
    "'abc 123'.find('[0-9]+') == '123'",
    "'abc 123'.find('xyz') == ''",
    "'123 abc 456'.findAll('[0-9]+') == ['123', '456']",
    "'123 abc 456'.findAll('[0-9]+', 1) == ['123']",
    "'123 abc 456'.findAll('[0-9]+', -1) == ['123', '456']",
    "'123 abc 456'.findAll('xyz') == []",
    "optional.of(1).hasValue() && !optional.none().hasValue()",
    "optional.of(1).value() == 1",
    "optional.ofNonZeroValue('').hasValue() == false && optional.ofNonZeroValue('a').value() == 'a'",
    "optional.ofNonZeroValue(0).orValue(7) == 7 && optional.ofNonZeroValue([]).orValue([1]) == [1]",
    "optional.none().or(optional.of(2)).value() == 2",
    "optional.of(1).or(optional.of(2)).value() == 1",
    "optional.none().orValue(3) == 3",
    "{'a': 1}.?a.value() == 1 && !{'a': 1}.?b.hasValue()",
    "{'a': {'b': 1}}.?a.?b.orValue(0) == 1 && {'a': {}}.?a.?b.?c.orValue(0) == 0",
    "{'a': {'b': 1}}.?a.b.value() == 1",
    "[1, 2][?1].value() == 2 && ![1, 2][?5].hasValue()",
    "{'k': 1}[?'k'].value() == 1 && !{'k': 1}[?'x'].hasValue()",
    "[1, ?optional.none(), ?optional.of(3)] == [1, 3]",
    "{'a': 1, ?'b': optional.none(), ?'c': optional.of(3)} == {'a': 1, 'c': 3}",
    "optional.of(2).optMap(x, x * 2).value() == 4",
    "!optional.none().optMap(x, x * 2).hasValue()",
    "optional.of(2).optFlatMap(x, optional.of(x + 1)).value() == 3",
    "optional.unwrap([optional.of(1), optional.none(), optional.of(3)]) == [1, 3]",
    "[optional.of(1), optional.none()].unwrapOpt() == [1]",
    "optional.of(1) == optional.of(1) && optional.of(1) != optional.none()",
    "type(optional.none()) == optional_type",
];

const ERRORS: &[(&str, &str)] = &[
    (
        "url('../relative-path')",
        "URL parse error during conversion from string: parse \"../relative-path\": invalid URI for request",
    ),
    (
        "url('')",
        "URL parse error during conversion from string: parse \"\": empty url",
    ),
    (
        "url('https://example.com/%zz')",
        "invalid URL escape \"%zz\"",
    ),
    ("'abc'.find('(')", "Illegal regex"),
    ("optional.none().value()", "optional.none() dereference"),
    (
        "[1, ?2]",
        "cannot initialize optional entry from non-optional value",
    ),
];

#[test]
fn urls_regex_optionals() {
    all_true(TRUE);
    all_errors(ERRORS);
}
