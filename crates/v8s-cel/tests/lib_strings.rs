//! The cel-go strings extension; cases after cel-go's `ext/strings_test.go`.

mod common;

use common::{all_errors, all_true};

const TRUE: &[&str] = &[
    "'tacocat'.charAt(3) == 'o'",
    "'tacocat'.charAt(7) == ''",
    "'©αT'.charAt(0) == '©' && '©αT'.charAt(1) == 'α' && '©αT'.charAt(2) == 'T'",
    "'tacocat'.indexOf('') == 0",
    "'tacocat'.indexOf('ac') == 1",
    "'tacocat'.indexOf('none') == -1",
    "'tacocat'.indexOf('', 3) == 3",
    "'tacocat'.indexOf('a', 3) == 5",
    "'tacocat'.indexOf('at', 3) == 5",
    "'ta©o©αT'.indexOf('©') == 2",
    "'ta©o©αT'.indexOf('©', 3) == 4",
    "'ta©o©αT'.indexOf('©αT', 3) == 4",
    "'ta©o©αT'.indexOf('©α', 5) == -1",
    "'tacocat'.lastIndexOf('') == 7",
    "'tacocat'.lastIndexOf('at') == 5",
    "'tacocat'.lastIndexOf('none') == -1",
    "'tacocat'.lastIndexOf('', 3) == 3",
    "'tacocat'.lastIndexOf('a', 3) == 1",
    "'ta©o©αT'.lastIndexOf('©') == 4",
    "'ta©o©αT'.lastIndexOf('©', 3) == 2",
    "'ta©o©αT'.lastIndexOf('©α', 4) == 4",
    "'TacoCat'.lowerAscii() == 'tacocat'",
    "'TacoCÆt'.lowerAscii() == 'tacocÆt'",
    "'tacoCat'.upperAscii() == 'TACOCAT'",
    "'tacoCαt'.upperAscii() == 'TACOCαT'",
    "'12 days 12 hours'.replace('{0}', '2') == '12 days 12 hours'",
    "'{0} days {0} hours'.replace('{0}', '2') == '2 days 2 hours'",
    "'{0} days {0} hours'.replace('{0}', '2', 1).replace('{0}', '23') == '2 days 23 hours'",
    "'1 ©αT taco'.replace('αT', 'o©α') == '1 ©o©α taco'",
    "'hello hello'.replace('he', 'we', -1) == 'wello wello'",
    "'hello hello'.replace('he', 'we', 0) == 'hello hello'",
    "'abc'.replace('', '-') == '-a-b-c-'",
    "'hello world'.split(' ') == ['hello', 'world']",
    "'hello world events!'.split(' ', 0) == []",
    "'hello world events!'.split(' ', 1) == ['hello world events!']",
    "'hello world events!'.split(' ', 2) == ['hello', 'world events!']",
    "'hello world events!'.split(' ', -1) == ['hello', 'world', 'events!']",
    "'o©o©o©o'.split('©', -1) == ['o', 'o', 'o', 'o']",
    "'abc'.split('') == ['a', 'b', 'c']",
    "'abc'.split('', 2) == ['a', 'bc']",
    "'tacocat'.substring(4) == 'cat'",
    "'tacocat'.substring(7) == ''",
    "'tacocat'.substring(0, 4) == 'taco'",
    "'tacocat'.substring(4, 4) == ''",
    "'ta©o©αT'.substring(2, 6) == '©o©α'",
    "'ta©o©αT'.substring(7, 7) == ''",
    "' \\f\\n\\r\\t\\vtext  '.trim() == 'text'",
    "'\\u0085\\u00a0\\u1680text'.trim() == 'text'",
    "'text\\u2000\\u2001\\u2002\\u2028\\u2029\\u202F\\u205F\\u3000'.trim() == 'text'",
    "['x', 'y'].join() == 'xy'",
    "['x', 'y'].join('-') == 'x-y'",
    "[].join() == ''",
    "[].join('-') == ''",
    "strings.quote('first\\nsecond') == '\"first\\\\nsecond\"'",
    "strings.quote('verbatim') == '\"verbatim\"'",
    "strings.quote('a \"b\"') == '\"a \\\\\"b\\\\\"\"'",
    "'%s %d'.format(['a', 1]) == 'a 1'",
    "'%%'.format([]) == '%'",
    "'%.2f'.format([3.14159]) == '3.14'",
    "'%f'.format([2.5]) == '2.500000'",
    "'%e'.format([1234.5]) == '1.234500e+03'",
    "'%x %X %o %b'.format([255, 255, 8, 5]) == 'ff FF 10 101'",
    "'%x'.format(['hi']) == '6869'",
    "'%s'.format([[1, 'a', true]]) == '[1, a, true]'",
    "'%s'.format([{'a': 1}]) == '{a: 1}'",
    "'%s'.format([null]) == 'null'",
    "'%s'.format([duration('90s')]) == '90s'",
];

const ERRORS: &[(&str, &str)] = &[
    ("'tacocat'.charAt(30) == ''", "index out of range: 30"),
    ("'tacocat'.indexOf('a', 30) == -1", "index out of range: 30"),
    (
        "'tacocat'.lastIndexOf('a', -1) == -1",
        "index out of range: -1",
    ),
    (
        "'tacocat'.lastIndexOf('a', 30) == -1",
        "index out of range: 30",
    ),
    ("'tacocat'.substring(40) == 'cat'", "index out of range: 40"),
    ("'tacocat'.substring(-1) == 'cat'", "index out of range: -1"),
    (
        "'tacocat'.substring(1, 50) == 'cat'",
        "index out of range: 50",
    ),
    (
        "'tacocat'.substring(49, 50) == 'cat'",
        "index out of range: 49",
    ),
    (
        "'tacocat'.substring(4, 3) == ''",
        "invalid substring range. start: 4, end: 3",
    ),
    (
        "'%d'.format(['a'])",
        "decimal clause can only be used on integers",
    ),
    ("'%s %s'.format(['a'])", "index 1 out of range"),
    ("'%z'.format([1])", "unrecognized formatting clause \"z\""),
    ("'abc'.reverse()", "no such overload"),
    ("[1, 2].join()", "no such overload"),
    ("42.charAt(1)", "no such overload"),
];

#[test]
fn strings() {
    all_true(TRUE);
    all_errors(ERRORS);
}
