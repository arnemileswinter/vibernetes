//! The Common Expression Language as Kubernetes runs it: the environment admission
//! policies, match conditions and validation rules compile against, with the cost
//! limits that make expressions from API objects safe to evaluate in the API server.

mod ast;
mod check;
mod cost;
pub mod device;
mod engine;
mod error;
mod escape;
mod estimate;
mod functions;
mod inspect;
mod interp;
mod reserved;
mod time;
mod value;

use v8s_api::schema::Schema;

pub use crate::cost::{Budget, MATCH_CONDITIONS_BUDGET, PER_CALL_LIMIT, RUNTIME_BUDGET};
pub use crate::error::{CompileError, EvalError};
pub use crate::functions::{AccessCheck, Authorizer, Decision, ResourceTarget, Target};
pub use crate::interp::{Activation, LazyVariables};
pub use crate::reserved::RESERVED;
pub use crate::value::{Key, MapValue, NotJson, ObjectValue, Value};

use crate::ast::Node;
use crate::check::{Checker, Declared};
use crate::functions::Libraries;

/// Bytes of source an expression may have.
pub const MAX_EXPRESSION_LENGTH: usize = 16 * 1024;

/// Nesting an expanded expression may have; what the evaluator's recursion is sized
/// for.
const MAX_DEPTH: usize = 200;

/// Stack of the thread an expression is compiled on; what [`engine`]'s nesting limit
/// needs in an unoptimized build, twice over. Only the touched part is ever resident.
const COMPILE_STACK: usize = 32 * 1024 * 1024;

/// The name of the threads expressions are compiled on. A panic on one of them is
/// contained: [`Env::compile`] reports it as a compile error.
pub const COMPILER_THREAD: &str = "cel-compile";

/// What a declared variable holds.
#[derive(Debug, Clone, Copy)]
pub enum Type<'s> {
    /// Anything; fields are looked up when the expression runs.
    Dyn,
    /// A value of that schema; unknown fields are compile errors. Bind it with
    /// [`Value::from_json_typed`].
    Schema(Schema<'s>),
}

/// What expressions may name: variables, and the libraries that are not always on.
#[derive(Debug, Clone, Default)]
pub struct Env<'s> {
    variables: Vec<(String, Declared<'s>)>,
    libraries: Libraries,
    mutation: bool,
    bindings: bool,
    escaped_names: bool,
}

impl<'s> Env<'s> {
    /// The Kubernetes base environment without variables.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Declares a variable. A later declaration of the same name replaces the earlier.
    #[must_use]
    pub fn variable(mut self, name: &str, kind: Type<'s>) -> Self {
        let declared = match kind {
            Type::Dyn => Declared::Dyn,
            Type::Schema(schema) => Declared::Schema(schema),
        };
        self.declare(name, declared);
        self
    }

    /// Declares a variable whose fields are expressions evaluated on first use, as
    /// `variables` in admission policies. Bind it with [`Activation::bind_lazy`].
    #[must_use]
    pub fn lazy_variables<I>(mut self, name: &str, fields: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<String>,
    {
        let fields = fields.into_iter().map(Into::into).collect();
        self.declare(name, Declared::Lazy(fields));
        self
    }

    /// Declares the `authorizer` variable and its functions.
    #[must_use]
    pub fn authorizer(mut self, enabled: bool) -> Self {
        self.libraries.authz = enabled;
        self.variables.retain(|(name, _)| name != "authorizer");
        if enabled {
            self.variables
                .push(("authorizer".to_owned(), Declared::Dyn));
        }
        self
    }

    /// Turns on what mutating admission policies use: `Object{…}` and `JSONPatch{…}`
    /// construction and `jsonpatch.escapeKey`.
    #[must_use]
    pub const fn mutation(mut self, enabled: bool) -> Self {
        self.mutation = enabled;
        self.libraries.jsonpatch = enabled;
        self
    }

    /// Turns on `cel.bind`, which the Kubernetes base environment does not have.
    #[must_use]
    pub const fn bindings(mut self, enabled: bool) -> Self {
        self.bindings = enabled;
        self
    }

    /// Lets a field be named as Kubernetes escapes names that are not identifiers:
    /// `x.example__dot__org` is `x["example.org"]`.
    #[must_use]
    pub const fn escaped_names(mut self, enabled: bool) -> Self {
        self.escaped_names = enabled;
        self
    }

    fn declare(&mut self, name: &str, declared: Declared<'s>) {
        self.variables.retain(|(existing, _)| existing != name);
        self.variables.push((name.to_owned(), declared));
    }

    /// Parses and checks an expression.
    ///
    /// # Errors
    /// Syntax errors, names and functions the environment does not declare, and
    /// expressions that are too long or nested too deeply.
    pub fn compile(&self, source: &str) -> Result<Program, CompileError> {
        if source.len() > MAX_EXPRESSION_LENGTH {
            return Err(CompileError {
                message: format!(
                    "expression code point size exceeds limit: size: {}, limit {MAX_EXPRESSION_LENGTH}",
                    source.chars().count()
                ),
            });
        }
        // The parser recurses through a dozen grammar rules per nesting level, more
        // than a caller's stack is sure to hold; a thread of its own bounds that, and
        // a panic of the compiler ends there as a compile error.
        let failed = |what: &str| CompileError {
            message: format!("ERROR: <input>:1:1: {what}"),
        };
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .name(COMPILER_THREAD.to_owned())
                .stack_size(COMPILE_STACK)
                .spawn_scoped(scope, || self.compile_here(source))
                .map_err(|_| failed("the compiler could not start"))?
                .join()
                .map_err(|_| failed("the compiler failed"))?
        })
    }

    fn compile_here(&self, source: &str) -> Result<Program, CompileError> {
        let mut parsed = engine::Parser::new(self.bindings)
            .parse(source, MAX_DEPTH)
            .map_err(|message| CompileError { message })?;
        if self.escaped_names {
            escape::resolve(&mut parsed.root);
        }
        let mut checker = Checker::new(&self.variables, self.libraries, self.mutation);
        let schema = checker.node(&mut parsed.root);
        if !checker.problems.is_empty() {
            let message = checker
                .problems
                .iter()
                .map(|(id, problem)| {
                    let (line, column) = parsed.position(*id);
                    let text = source.lines().nth(line - 1).unwrap_or("");
                    let pointer: String = text
                        .chars()
                        .take(column - 1)
                        .map(|c| if c == '\t' { '\t' } else { '.' })
                        .collect();
                    format!("ERROR: <input>:{line}:{column}: {problem}\n | {text}\n | {pointer}^")
                })
                .collect::<Vec<_>>()
                .join("\n");
            return Err(CompileError { message });
        }
        let max_cost = estimate::Estimator::new(&self.variables).max_cost(&parsed.root);
        let typed = self
            .variables
            .iter()
            .any(|(_, declared)| matches!(declared, Declared::Schema(_)));
        let output = inspect::output(&parsed.root, schema);
        Ok(Program {
            typed,
            output,
            root: parsed.root,
            libraries: self.libraries,
            max_cost,
        })
    }
}

/// A checked expression, ready to evaluate any number of times.
#[derive(Debug)]
pub struct Program {
    /// Whether a schema names the fields of its values.
    typed: bool,
    output: Option<&'static str>,
    root: Node,
    libraries: Libraries,
    max_cost: u64,
}

/// How often a value of the schema fits into one request: what the cost of a rule on
/// it is multiplied by when nothing bounds the lists and maps it sits in.
#[must_use]
pub fn max_cardinality(schema: Schema<'_>) -> u64 {
    estimate::max_cardinality(schema)
}

impl Program {
    /// The most an evaluation costs, estimated from the bounds the schemas of the
    /// variables declare, as cel-go's checker does it.
    #[must_use]
    pub const fn max_cost(&self) -> u64 {
        self.max_cost
    }

    /// The type of every result, as [`Value::type_name`] says it, where compiling the
    /// expression already settles that.
    #[must_use]
    pub const fn output(&self) -> Option<&'static str> {
        self.output
    }

    /// Whether the expression reads the field `variable.field`.
    #[must_use]
    pub fn reads(&self, variable: &str, field: &str) -> bool {
        inspect::reads(&self.root, variable, field)
    }

    /// Evaluates against the bindings, spending from the budget. Runs on the caller's
    /// stack and gives up once it has used 256 KiB of it.
    ///
    /// # Errors
    /// The expression's own error (`no such key: x`), or the cost, memory or time
    /// limit it ran into.
    pub fn eval(
        &self,
        activation: &Activation<'_>,
        budget: &mut Budget,
    ) -> Result<Value, EvalError> {
        let tracker = cost::Tracker::new(budget);
        let mut interp = interp::Interp::new(activation, tracker, self.libraries, self.typed);
        let result = interp.eval(&self.root);
        interp.finish();
        match result {
            Err(EvalError::NoOverload) => Err(EvalError::Failed("no such overload".to_owned())),
            other => other,
        }
    }
}
