//! Compiled device selectors, kept across scheduling attempts: classes and claims
//! repeat a handful of expressions.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use v8s_cel::{Env, Program, device};

/// Expressions kept. A cluster uses few; past this the cache starts over.
const CAPACITY: usize = 128;

pub type Compiled = Arc<Result<Program, String>>;

pub struct Selectors {
    env: Env<'static>,
    programs: Mutex<BTreeMap<Box<str>, Compiled>>,
}

impl Default for Selectors {
    fn default() -> Self {
        Self {
            env: device::env(),
            programs: Mutex::default(),
        }
    }
}

impl std::fmt::Debug for Selectors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Selectors").finish_non_exhaustive()
    }
}

impl Selectors {
    /// The program of the expression, or why it does not compile.
    pub fn get(&self, expression: &str) -> Compiled {
        let mut programs = self.programs.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(known) = programs.get(expression) {
            return Arc::clone(known);
        }
        if programs.len() >= CAPACITY {
            programs.clear();
        }
        let compiled = Arc::new(self.env.compile(expression).map_err(|error| error.message));
        programs.insert(expression.into(), Arc::clone(&compiled));
        compiled
    }
}
