//! What can go wrong, in the words cel-go uses.

/// An expression was refused before evaluation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct CompileError {
    /// One `ERROR: <input>:line:column: …` block per problem, as cel-go prints them.
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EvalError {
    /// An error of the expression itself. `&&` and `||` can absorb it.
    #[error("{0}")]
    Failed(String),
    /// The expression spent more than one expression may.
    #[error("operation cancelled: actual cost limit exceeded")]
    CostLimitExceeded,
    /// The expressions of the request together spent more than they may.
    #[error("running out of cost budget")]
    BudgetExhausted,
    /// The expression did far more work than its cost says.
    #[error("operation cancelled: work limit exceeded")]
    WorkLimitExceeded,
    #[error("operation interrupted: deadline exceeded")]
    DeadlineExceeded,
    #[error("operation cancelled: memory limit exceeded")]
    MemoryLimitExceeded,
    /// The expression nests deeper than the evaluator's share of the stack holds.
    #[error("operation cancelled: nesting limit exceeded")]
    NestingLimitExceeded,
    /// The evaluator panicked. That ends the one evaluation.
    #[error("operation cancelled: the evaluator failed")]
    Panicked,
    /// No candidate of a function accepts the arguments. Internal to dispatch; reaches
    /// callers as its message.
    #[error("no such overload")]
    NoOverload,
}

impl EvalError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self::Failed(message.into())
    }

    /// Whether the error ends the evaluation whatever the expression does with errors.
    #[must_use]
    pub const fn is_fatal(&self) -> bool {
        !matches!(self, Self::Failed(_) | Self::NoOverload)
    }

    /// Whether the evaluator gave up where upstream's would have gone on: what the
    /// expression says is not known then.
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        self.is_fatal() && !matches!(self, Self::CostLimitExceeded | Self::BudgetExhausted)
    }
}

pub(crate) type Result<T = crate::value::Value> = std::result::Result<T, EvalError>;
