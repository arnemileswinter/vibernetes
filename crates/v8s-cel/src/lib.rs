//! The Common Expression Language as Kubernetes runs it: the environment admission
//! policies, match conditions and validation rules compile against, with the cost
//! limits that make expressions from API objects safe to evaluate in the API server.

mod ast;
mod check;
mod cost;
mod declarations;
pub mod device;
mod engine;
mod error;
mod escape;
mod estimate;
mod functions;
mod inspect;
mod interp;
mod list;
mod literals;
mod overloads;
mod reserved;
pub mod rule;
mod time;
mod typecheck;
mod types;
mod unify;
mod value;

use std::panic::{AssertUnwindSafe, catch_unwind};

use v8s_api::schema::Schema;

pub use crate::cost::{Budget, MATCH_CONDITIONS_BUDGET, PER_CALL_LIMIT, RUNTIME_BUDGET};
pub use crate::error::{CompileError, EvalError};
pub use crate::functions::{AccessCheck, Authorizer, Decision, ResourceTarget, Target};
pub use crate::interp::{Activation, LazyVariables};
pub use crate::list::{List, ListKind};
pub use crate::reserved::RESERVED;
pub use crate::types::ResultType;
pub use crate::value::{Key, MapValue, NotJson, ObjectValue, Value};

use crate::ast::Node;
use crate::check::{Checker, Declared, schema_type};
use crate::functions::Libraries;
use crate::typecheck::TypeChecker;
use crate::types::{Sig, Ty};

/// Bytes of source an expression may have.
pub const MAX_EXPRESSION_LENGTH: usize = 16 * 1024;

/// Nesting an expanded expression may have; what the evaluator's recursion is sized
/// for.
const MAX_DEPTH: usize = 200;

/// Levels the values an expression builds may nest: lists in lists and the like. What
/// walks, drops or converts a value recurses once per level.
const NESTING_LIMIT: usize = 500;

/// Stack of the thread an expression is compiled on; what [`engine`]'s nesting limit
/// needs in an unoptimized build, twice over. Only the touched part is ever resident.
const COMPILE_STACK: usize = 32 * 1024 * 1024;

/// The name of the threads expressions are compiled on. A panic on one of them is
/// contained: [`Env::compile`] reports it as a compile error.
pub const COMPILER_THREAD: &str = "cel-compile";

/// Problems a message lists; it repeats the expression for each.
const MAX_PROBLEMS: usize = 100;

/// What a declared variable holds.
#[derive(Debug, Clone, Copy)]
pub enum Type<'s> {
    /// Anything; fields are looked up when the expression runs.
    Dyn,
    /// A value of that schema; unknown fields are compile errors. Bind it with
    /// [`Value::from_json_typed`].
    Schema(Schema<'s>),
    /// An optional of a value of that schema.
    OptionalSchema(Schema<'s>),
    /// `request` in admission policies and match conditions.
    AdmissionRequest,
    /// `namespaceObject` in admission policies.
    Namespace,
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
            Type::OptionalSchema(schema) => Declared::Typed(Ty::optional(schema_type(schema))),
            Type::AdmissionRequest => Declared::Typed(declarations::ADMISSION_REQUEST.ty()),
            Type::Namespace => Declared::Typed(declarations::NAMESPACE.ty()),
        };
        self.declare(name, declared);
        self
    }

    /// Declares a variable whose fields are expressions evaluated on first use, as
    /// `variables` in admission policies. Bind it with [`Activation::bind_lazy`].
    #[must_use]
    pub fn lazy_variables<I>(self, name: &str, fields: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<String>,
    {
        let untyped = |field: I::Item| (field.into(), ResultType::default());
        self.typed_variables(name, fields.into_iter().map(untyped))
    }

    /// As [`Self::lazy_variables`], with what each expression evaluates to.
    #[must_use]
    pub fn typed_variables(
        mut self,
        name: &str,
        fields: impl IntoIterator<Item = (String, ResultType)>,
    ) -> Self {
        self.declare(name, Declared::Lazy(fields.into_iter().collect()));
        self
    }

    /// Declares the `authorizer` variable and its functions, and
    /// `authorizer.requestResource`.
    #[must_use]
    pub fn authorizer(mut self, enabled: bool) -> Self {
        self.libraries.authz = enabled;
        for (name, sig) in [
            ("authorizer", overloads::AUTHORIZER),
            ("authorizer.requestResource", overloads::RESOURCE_CHECK),
        ] {
            self.variables.retain(|(existing, _)| existing != name);
            if enabled {
                self.declare_as(name, sig);
            }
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

    /// Declares `device`, whose sizes the schema tells.
    pub(crate) fn device(mut self, schema: Schema<'s>) -> Self {
        self.declare(device::DEVICE, Declared::Device(schema));
        self
    }

    pub(crate) fn declare_as(&mut self, name: &str, sig: Sig) {
        self.declare(name, Declared::Typed(sig.ty()));
    }

    fn declare(&mut self, name: &str, declared: Declared<'s>) {
        self.variables.retain(|(existing, _)| existing != name);
        self.variables.push((name.to_owned(), declared));
    }

    /// Parses an expression that is in use already. Types are left to its evaluation:
    /// one that was stored by other rules than [`Self::check`] has now still works.
    ///
    /// # Errors
    /// Syntax errors, names and functions the environment does not declare, and
    /// expressions that are too long or nested too deeply.
    pub fn compile(&self, source: &str) -> Result<Program, CompileError> {
        self.on_own_stack(source, false)
    }

    /// Parses an expression that is about to be stored and checks its types, as
    /// upstream's API server does; [`Program::result_type`] is known then.
    ///
    /// # Errors
    /// Those of [`Self::compile`], values used as what they are not, and literals that
    /// no evaluation accepts.
    pub fn check(&self, source: &str) -> Result<Program, CompileError> {
        self.on_own_stack(source, true)
    }

    fn on_own_stack(&self, source: &str, typed: bool) -> Result<Program, CompileError> {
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
                .spawn_scoped(scope, || self.compile_here(source, typed))
                .map_err(|_| failed("the compiler could not start"))?
                .join()
                .map_err(|_| failed("the compiler failed"))?
        })
    }

    fn compile_here(&self, source: &str, typed: bool) -> Result<Program, CompileError> {
        let mut parsed = engine::Parser::new(self.bindings)
            .parse(source, MAX_DEPTH)
            .map_err(|message| CompileError { message })?;
        if self.escaped_names {
            escape::resolve(&mut parsed.root);
        }
        let mut result = ResultType::default();
        let mut types = None;
        if typed {
            let checker = TypeChecker::new(&self.variables, self.libraries, self.mutation);
            let (ty, found) = checker
                .check(&parsed.root)
                .map_err(|problems| refusal(&parsed, source, &problems))?;
            let problems = literals::check(&parsed.root, &found);
            if !problems.is_empty() {
                return Err(refusal(&parsed, source, &problems));
            }
            result = ResultType::of(&ty);
            types = Some(found);
        }
        let mut checker = Checker::new(&self.variables, self.libraries, self.mutation);
        let schema = checker.node(&mut parsed.root);
        if !checker.problems.is_empty() {
            return Err(refusal(&parsed, source, &checker.problems));
        }
        let nesting = inspect::nesting(&parsed.root);
        if nesting > NESTING_LIMIT {
            return Err(CompileError {
                message: format!(
                    "ERROR: <input>:1:1: values can nest deeper than {NESTING_LIMIT} levels"
                ),
            });
        }
        let max_cost =
            estimate::Estimator::new(&self.variables, types.as_ref()).max_cost(&parsed.root);
        let typed = self
            .variables
            .iter()
            .any(|(_, declared)| declared.schema().is_some());
        let output = inspect::output(&parsed.root, schema);
        Ok(Program {
            typed,
            output,
            root: parsed.root,
            libraries: self.libraries,
            max_cost,
            result,
            nesting,
        })
    }
}

/// The problems of an expression, found by node, as cel-go prints them.
fn refusal(parsed: &engine::Parsed, source: &str, problems: &[(u64, String)]) -> CompileError {
    let mut placed: Vec<_> = problems
        .iter()
        .map(|(id, problem)| (parsed.position(*id), problem))
        .collect();
    placed.sort_by_key(|(position, _)| *position);
    let mut blocks: Vec<String> = placed
        .iter()
        .take(MAX_PROBLEMS)
        .map(|((line, column), problem)| {
            let text = source.lines().nth(line - 1).unwrap_or("");
            let text = text.replace('\t', " ");
            let mut chars = text.chars();
            let before = chars.by_ref().take(column - 1);
            let dots: String = before
                .map(|c| if c.is_ascii() { '.' } else { '．' })
                .collect();
            let pointer = if chars.next().is_none_or(|c| c.is_ascii()) {
                '^'
            } else {
                '＾'
            };
            format!("ERROR: <input>:{line}:{column}: {problem}\n | {text}\n | {dots}{pointer}")
        })
        .collect();
    if placed.len() > MAX_PROBLEMS {
        let more = placed.len() - MAX_PROBLEMS;
        blocks.push(format!("{more} more errors were truncated"));
    }
    CompileError {
        message: blocks.join("\n"),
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
    result: ResultType,
    nesting: usize,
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

    /// What the expression evaluates to: `dyn` unless [`Env::check`] compiled it.
    #[must_use]
    pub const fn result_type(&self) -> &ResultType {
        &self.result
    }

    /// Evaluates against the bindings, spending from the budget. Runs on the caller's
    /// stack and gives up once it has used 256 KiB of it.
    ///
    /// # Errors
    /// The expression's own error (`no such key: x`), or the cost, memory or time
    /// limit it ran into. A panic of the evaluator is an error as well.
    pub fn eval(
        &self,
        activation: &Activation<'_>,
        budget: &mut Budget,
    ) -> Result<Value, EvalError> {
        let tracker = cost::Tracker::new(budget);
        let mut interp = interp::Interp::new(activation, tracker, self.libraries, self.typed);
        let result = catch_unwind(AssertUnwindSafe(|| interp.eval(&self.root)))
            .unwrap_or(Err(EvalError::Panicked));
        interp.finish();
        match result {
            Err(EvalError::NoOverload) => Err(EvalError::Failed("no such overload".to_owned())),
            other => other,
        }
    }
}
