//! The Kubernetes list library and the cel-go lists and sets extensions; cases after
//! upstream's `lists.go` examples, `ext/lists_test.go` and `ext/sets_test.go`.

mod common;

use common::{all_errors, all_true};

const TRUE: &[&str] = &[
    "[1, 2, 3].isSorted()",
    "!['c', 'a'].isSorted()",
    "[].isSorted() && [1.0, 1.0].isSorted() && [true].isSorted()",
    "[duration('1s'), duration('2s')].isSorted()",
    "[1, 3].sum() == 4 && [1.0, 3.0].sum() == 4.0 && [1u, 3u].sum() == 4u",
    "[].sum() == 0",
    "[duration('1m'), duration('1s')].sum() == duration('1m1s')",
    "[1, 3].min() == 1 && [1, 3].max() == 3",
    "['b', 'a'].min() == 'a' && ['b', 'a'].max() == 'b'",
    "[1, 2, 2, 3].indexOf(2) == 1 && [1, 2, 2, 3].lastIndexOf(2) == 2",
    "['a', 'b'].indexOf('x') == -1 && ['a', 'b'].lastIndexOf('x') == -1",
    "[1, 2, 3, 4].slice(1, 3) == [2, 3]",
    "[1, 2, 3, 4].slice(2, 2) == []",
    "[1, [2, 3], [[4]]].flatten() == [1, 2, 3, [4]]",
    "[1, [2, [3, [4]]]].flatten(2) == [1, 2, 3, [4]]",
    "[1, [2, [3, [4]]]].flatten(0) == [1, [2, [3, [4]]]]",
    "[].flatten() == []",
    "[1, 2, 2, 3, 3, 3].distinct() == [1, 2, 3]",
    "['b', 'b', 'c', 'a', 'c'].distinct() == ['b', 'c', 'a']",
    "[1, 1.0, 2].distinct() == [1, 2]",
    "[[1], [1], [2]].distinct() == [[1], [2]]",
    "lists.range(4) == [0, 1, 2, 3]",
    "lists.range(0) == []",
    "[5, 3, 1].reverse() == [1, 3, 5]",
    "[].reverse() == []",
    "[3, 2, 1].sort() == [1, 2, 3]",
    "['b', 'c', 'a'].sort() == ['a', 'b', 'c']",
    "[true, false].sort() == [false, true]",
    "[].sort() == []",
    "['foo', 'bar', 'baz'].sortBy(e, e) == ['bar', 'baz', 'foo']",
    "[{'name': 'foo', 'score': 0}, {'name': 'bar', 'score': -10}, {'name': 'baz', 'score': 1000}].sortBy(e, e.score).map(e, e.name) == ['bar', 'foo', 'baz']",
    "[3, 1, 2].sortBy(e, -e) == [3, 2, 1]",
    "[1, 2, 3].first().value() == 1 && [1, 2, 3].last().value() == 3",
    "![].first().hasValue() && ![].last().hasValue()",
    "sets.contains([], [])",
    "sets.contains([1], [])",
    "sets.contains([1, 2, 3, 4], [2, 3])",
    "sets.contains([1], [1.0, 1])",
    "sets.contains([1, 2], [2u, 2.0])",
    "!sets.contains([1], [2])",
    "!sets.contains([1], [1, 2])",
    "!sets.contains([1], ['1', 1])",
    "sets.equivalent([], [])",
    "sets.equivalent([1], [1, 1])",
    "sets.equivalent([1], [1u, 1.0])",
    "sets.equivalent([1, 2, 3], [3u, 2.0, 1])",
    "!sets.equivalent([2, 1], [1])",
    "!sets.equivalent([1], [1, 2])",
    "!sets.equivalent([1, 2], [2u, 2, 2.0])",
    "sets.intersects([1], [1])",
    "sets.intersects([1], [1, 1])",
    "sets.intersects([1], [1.0, 2])",
    "sets.intersects([[1], [2, 3]], [[1, 2], [2, 3.0]])",
    "!sets.intersects([], [])",
    "!sets.intersects([1], [])",
    "!sets.intersects([1], [2])",
    "!sets.intersects([1], ['1', 2])",
];

const ERRORS: &[(&str, &str)] = &[
    ("[].min()", "min called on empty list"),
    ("[].max()", "max called on empty list"),
    (
        "[1, 2, 3, 4].slice(3, 0)",
        "cannot slice(3, 0), start index must be less than or equal to end index",
    ),
    (
        "[1, 2, 3, 4].slice(0, 10)",
        "cannot slice(0, 10), list is length 4",
    ),
    (
        "[1, 2, 3, 4].slice(-5, 10)",
        "cannot slice(-5, 10), negative indexes not supported",
    ),
    (
        "[1, 2, 3, 4].slice(-5, -3)",
        "cannot slice(-5, -3), negative indexes not supported",
    ),
    ("[1, 2].flatten(-1)", "level must be non-negative"),
    ("[1, 'a'].sort()", "list elements must have the same type"),
    (
        "[1, 2].sortBy(e, e == 1 ? 'a' : 2)",
        "list elements must have the same type",
    ),
    ("[[1], [2]].sort()", "list elements must have the same type"),
    ("[1, 'a'].isSorted()", "no such overload"),
    ("lists.range(100000000)", "exceeds the limit"),
];

#[test]
fn lists_and_sets() {
    all_true(TRUE);
    all_errors(ERRORS);
}
