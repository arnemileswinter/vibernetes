//! The expression tree the evaluator walks: macros already expanded.

use crate::value::Value;

#[derive(Debug)]
pub(crate) struct Node {
    pub id: u64,
    pub expr: Expr,
}

#[derive(Debug)]
pub(crate) enum Expr {
    Literal(Value),
    Ident(String),
    Select {
        operand: Box<Node>,
        field: String,
        /// `has(operand.field)`.
        test: bool,
    },
    Call {
        function: String,
        target: Option<Box<Node>>,
        args: Vec<Node>,
    },
    List {
        elements: Vec<Node>,
        /// Indices of elements written `?e`.
        optional: Vec<usize>,
    },
    Map(Vec<Entry<Node>>),
    Struct {
        type_name: String,
        fields: Vec<Entry<String>>,
    },
    Comprehension(Box<Comprehension>),
}

#[derive(Debug)]
pub(crate) struct Entry<K> {
    pub id: u64,
    pub key: K,
    pub value: Node,
    pub optional: bool,
}

#[derive(Debug)]
pub(crate) struct Comprehension {
    pub range: Node,
    pub iter_var: String,
    pub iter_var2: Option<String>,
    pub accu_var: String,
    pub accu_init: Node,
    pub condition: Node,
    pub step: Node,
    pub result: Node,
}
