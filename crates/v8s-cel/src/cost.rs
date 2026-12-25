//! Cost accounting: every evaluation charges what cel-go's cost tracker with the
//! Kubernetes estimator would charge, against a per-expression limit and a budget shared
//! by the expressions of one request. What a call does beyond what it costs there, such
//! as walking a list that holds itself many times over, is counted in steps, which have
//! limits of their own. A memory guard and a deadline bound the rest.

use std::time::Instant;

use crate::error::EvalError;
use crate::value::Value;

/// Cost one expression may spend.
pub const PER_CALL_LIMIT: u64 = 1_000_000;
/// Cost the expressions of one policy binding or custom resource may spend per request.
pub const RUNTIME_BUDGET: u64 = 10_000_000;
/// Cost the match conditions of one webhook or policy may spend per request.
pub const MATCH_CONDITIONS_BUDGET: u64 = 2_500_000;

/// Bytes one evaluation may hold in the strings and aggregates it builds: eight times
/// the largest request body.
pub(crate) const MEMORY_LIMIT: u64 = 8 * 3 * 1024 * 1024;

/// Steps for each unit of cost an expression or a request may spend: so many that the
/// cost limit is what ordinary expressions meet first.
const STEPS_PER_COST: u64 = 10;
/// Bytes of text that are gone through in one step.
const BYTES_PER_STEP: u64 = 64;
/// Steps between two looks at the clock.
const CLOCK_INTERVAL: u64 = 4096;
/// The steps a charge counts for there.
const STEPS_OF_CHARGE: u64 = 16;

const LIST_CREATE: u64 = 10;
const MAP_CREATE: u64 = 30;
const STRUCT_CREATE: u64 = 40;

/// What the expressions of one request may still spend.
#[derive(Debug, Clone)]
pub struct Budget {
    remaining: u64,
    per_call: u64,
    steps: u64,
    deadline: Option<Instant>,
}

impl Budget {
    #[must_use]
    pub const fn new(total: u64) -> Self {
        Self {
            remaining: total,
            per_call: PER_CALL_LIMIT,
            steps: total.saturating_mul(STEPS_PER_COST),
            deadline: None,
        }
    }

    #[must_use]
    pub const fn with_per_call_limit(mut self, limit: u64) -> Self {
        self.per_call = limit;
        self
    }

    /// Evaluations fail once this instant has passed.
    #[must_use]
    pub const fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    #[must_use]
    pub const fn remaining(&self) -> u64 {
        self.remaining
    }
}

pub(crate) struct Tracker<'a> {
    budget: &'a mut Budget,
    limit: u64,
    spent: u64,
    step_limit: u64,
    steps: u64,
    held: u64,
    until_clock: u64,
}

impl<'a> Tracker<'a> {
    pub fn new(budget: &'a mut Budget) -> Self {
        let limit = budget.per_call.min(budget.remaining);
        let step_limit = budget
            .per_call
            .saturating_mul(STEPS_PER_COST)
            .min(budget.steps);
        Self {
            budget,
            limit,
            spent: 0,
            step_limit,
            steps: 0,
            held: 0,
            until_clock: CLOCK_INTERVAL,
        }
    }

    pub fn charge(&mut self, cost: u64) -> Result<(), EvalError> {
        self.spent = self.spent.saturating_add(cost);
        if self.spent > self.limit {
            return Err(if self.limit < self.budget.per_call {
                EvalError::BudgetExhausted
            } else {
                EvalError::CostLimitExceeded
            });
        }
        self.watch_clock(STEPS_OF_CHARGE)
    }

    /// Counts work about to be done: a step for each value looked at.
    pub fn step(&mut self, steps: u64) -> Result<(), EvalError> {
        self.steps = self.steps.saturating_add(steps);
        if self.steps > self.step_limit {
            let own = self.budget.per_call.saturating_mul(STEPS_PER_COST);
            return Err(if self.step_limit < own {
                EvalError::BudgetExhausted
            } else {
                EvalError::CostLimitExceeded
            });
        }
        self.watch_clock(steps)
    }

    /// Counts going through text.
    pub fn read(&mut self, bytes: u64) -> Result<(), EvalError> {
        self.step(bytes / BYTES_PER_STEP)
    }

    /// Counts looking at each of the items, text included, that many times.
    pub fn walk(&mut self, items: &[Value], times: u64) -> Result<(), EvalError> {
        for item in items {
            self.step(times.saturating_mul(1 + item.bytes() / BYTES_PER_STEP))?;
        }
        Ok(())
    }

    fn watch_clock(&mut self, steps: u64) -> Result<(), EvalError> {
        if steps < self.until_clock {
            self.until_clock -= steps;
            return Ok(());
        }
        self.until_clock = CLOCK_INTERVAL;
        if self.budget.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(EvalError::DeadlineExceeded);
        }
        Ok(())
    }

    /// Accounts for memory a new value holds, and for the work of filling it.
    pub fn hold(&mut self, value: &Value) -> Result<(), EvalError> {
        self.hold_bytes(value.weight())
    }

    pub fn hold_bytes(&mut self, bytes: u64) -> Result<(), EvalError> {
        self.held = self.held.saturating_add(bytes);
        if self.held > MEMORY_LIMIT {
            return Err(EvalError::MemoryLimitExceeded);
        }
        self.read(bytes)
    }

    /// Settles the evaluation against the request's budget.
    pub fn finish(self) {
        self.budget.remaining = self.budget.remaining.saturating_sub(self.spent);
        self.budget.steps = self.budget.steps.saturating_sub(self.steps);
    }
}

pub(crate) const fn list_create() -> u64 {
    LIST_CREATE
}

pub(crate) const fn map_create() -> u64 {
    MAP_CREATE
}

pub(crate) const fn struct_create() -> u64 {
    STRUCT_CREATE
}

/// The size cel-go's tracker sees: the length of strings, bytes, lists and maps, 1 for
/// everything else.
fn size(value: &Value) -> u64 {
    (match value {
        Value::String(s) => s.len(),
        Value::Bytes(b) => b.len(),
        Value::List(items) => items.len(),
        Value::Map(entries) => entries.len(),
        _ => 1,
    }) as u64
}

/// `ceil(size × 0.1)`, the cost of walking a string, in the floating point arithmetic
/// of the reference: a multiple of ten can round up to one more than its tenth.
fn traversal(size: u64) -> u64 {
    let cost = (size as f64 * 0.1).ceil();
    if cost >= 18_446_744_073_709_551_616.0 {
        u64::MAX
    } else {
        cost as u64
    }
}

/// `ceil(size × 0.25)`, the cost attributed to a regular expression.
fn regex(size: u64) -> u64 {
    size.div_ceil(4)
}

/// Upstream's `traversalCost`: a tenth of the bytes of strings, rounded down, summed
/// over lists and maps; 1 for everything else.
fn deep_traversal(value: &Value, tracker: &mut Tracker<'_>) -> Result<u64, EvalError> {
    tracker.step(1)?;
    let mut cost = 0u64;
    match value {
        Value::String(_) | Value::Bytes(_) => cost = size(value) / 10,
        Value::List(items) => {
            for item in items.iter() {
                cost = cost.saturating_add(deep_traversal(item, tracker)?);
            }
        }
        Value::Map(entries) => {
            for (key, value) in entries.iter() {
                cost = cost
                    .saturating_add(deep_traversal(&key.to_value(), tracker)?)
                    .saturating_add(deep_traversal(value, tracker)?);
            }
        }
        _ => cost = 1,
    }
    Ok(cost)
}

/// What a call costs once its arguments are known. `args` includes the receiver.
/// The cost of `join` depends on its result and is charged by the function itself.
///
/// # Errors
/// When finding the cost takes more steps than are left.
pub(crate) fn call(
    function: &str,
    args: &[Value],
    tracker: &mut Tracker<'_>,
) -> Result<u64, EvalError> {
    let arg = |index: usize| args.get(index).map_or(1, size);
    let kubernetes = |value: Option<&Value>| {
        matches!(
            value,
            Some(
                Value::Quantity(_)
                    | Value::Ip(_)
                    | Value::Cidr(_)
                    | Value::Url(_)
                    | Value::Semver(_)
                    | Value::Format(_)
                    | Value::Authz(_)
            )
        )
    };
    Ok(match function {
        "check" => 350_000,
        "sets.contains" | "sets.intersects" => arg(0).saturating_mul(arg(1)).saturating_add(1),
        "sets.equivalent" => arg(0)
            .saturating_mul(arg(1))
            .saturating_mul(2)
            .saturating_add(1),
        "fieldSelector" | "labelSelector" if args.len() >= 2 => {
            let length = arg(1);
            length
                .div_ceil(2)
                .saturating_mul(LIST_CREATE + STRUCT_CREATE)
                .saturating_add(traversal(length))
                .saturating_add(LIST_CREATE)
        }
        "isSorted" | "sum" | "max" | "min" | "indexOf" | "lastIndexOf" | "includes"
            if !args.is_empty() =>
        {
            deep_traversal(&args[0], tracker)?
        }
        "url"
        | "lowerAscii"
        | "upperAscii"
        | "substring"
        | "trim"
        | "jsonpatch.escapeKey"
        | "cidr"
        | "isIP"
        | "isCIDR"
        | "quantity"
        | "isQuantity"
        | "semver"
        | "isSemver"
        | "startsWith"
        | "endsWith"
        | "strings.quote"
        | "format"
            if !args.is_empty() =>
        {
            traversal(arg(0))
        }
        "ip" if matches!(args.first(), Some(Value::String(_))) => traversal(arg(0)),
        "bytes" if matches!(args.first(), Some(Value::String(_))) => traversal(arg(0)),
        "string" if matches!(args.first(), Some(Value::Bytes(_))) => traversal(arg(0)),
        "replace" | "split" | "ip.isCanonical" if !args.is_empty() => {
            traversal(arg(0).saturating_mul(2))
        }
        "join" => 0,
        "find" | "findAll" | "matches" if args.len() >= 2 => {
            traversal(arg(0).saturating_add(1)).saturating_mul(regex(arg(1)))
        }
        "validate" => match args {
            [Value::Format(format), text] => traversal(size(text).saturating_add(1))
                .saturating_mul(regex(format.max_regex_size())),
            _ => 1,
        },
        "contains" if matches!(args, [Value::String(_), Value::String(_)]) => {
            traversal(arg(0)).saturating_mul(traversal(arg(1)))
        }
        "containsIP" if args.len() >= 2 => {
            let base = traversal(arg(0).saturating_mul(2));
            match &args[1] {
                Value::String(_) => base.saturating_add(traversal(arg(1))),
                _ => base,
            }
        }
        "containsCIDR" if args.len() >= 2 => {
            let base = traversal(arg(0).saturating_mul(2))
                .saturating_add(traversal(arg(0)))
                .saturating_add(1);
            match &args[1] {
                Value::String(_) => base.saturating_add(traversal(arg(1))),
                _ => base,
            }
        }
        "@in" if matches!(args.get(1), Some(Value::List(_))) => arg(1),
        "_==_" | "_!=_" if kubernetes(args.first()) => 1,
        "_==_" | "_!=_" | "_<_" | "_<=_" | "_>_" | "_>=_" if args.len() == 2 => {
            traversal(arg(0).min(arg(1)))
        }
        "_+_"
            if matches!(
                args,
                [Value::String(_), Value::String(_)] | [Value::Bytes(_), Value::Bytes(_)]
            ) =>
        {
            traversal(arg(0).saturating_add(arg(1)))
        }
        _ => 1,
    })
}

/// The cost of `join`, from its result.
pub(crate) fn join(result_len: usize) -> u64 {
    traversal((result_len as u64).saturating_mul(2))
}
