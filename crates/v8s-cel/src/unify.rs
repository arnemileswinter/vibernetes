//! Which types fit where: cel-go's assignability, with the bindings of type parameters
//! it finds on the way.

use std::collections::HashMap;

use crate::types::{Head, Param, Ty};

/// Steps one expression may take. Past them everything fits: what is wrong then shows
/// when the expression runs.
const MAX_STEPS: u32 = 2_000_000;

/// What type parameters stand for.
#[derive(Debug, Default)]
pub(crate) struct Mapping<'s> {
    bound: HashMap<Param, Ty<'s>>,
    /// What each binding of the attempt in progress replaced.
    undo: Vec<(Param, Option<Ty<'s>>)>,
    steps: u32,
}

/// Whether the first type is the other one, or that with less known of it.
fn less_specific(a: &Ty<'_>, b: &Ty<'_>) -> bool {
    match (a, b) {
        (Ty::Dyn | Ty::Param(_), _) => true,
        (_, Ty::Dyn | Ty::Param(_)) => false,
        (Ty::Compound(Head::Type, _), Ty::Compound(Head::Type, _)) => {
            match (a.parts(), b.parts()) {
                ([], _) => true,
                (_, []) => false,
                (a, b) => less_specific(&a[0], &b[0]),
            }
        }
        (Ty::Compound(head, _), Ty::Compound(other, _)) => {
            let (a, b) = (a.parts(), b.parts());
            head == other && a.len() == b.len() && a.iter().zip(b).all(|(a, b)| less_specific(a, b))
        }
        _ => a == b,
    }
}

/// The more general of two types that fit each other.
pub(crate) fn most_general<'s>(a: &Ty<'s>, b: &Ty<'s>) -> Ty<'s> {
    let general = if less_specific(a, b) { a } else { b };
    general.clone()
}

/// Whether `null` is a value of the type.
fn nullable(ty: &Ty<'_>) -> bool {
    matches!(
        ty,
        Ty::Null | Ty::Timestamp | Ty::Duration | Ty::Object(_) | Ty::Compound(Head::Opaque(_), _)
    )
}

impl<'s> Mapping<'s> {
    fn exhausted(&mut self) -> bool {
        self.steps = self.steps.saturating_add(1);
        self.steps > MAX_STEPS
    }

    pub fn bind(&mut self, param: Param, ty: Ty<'s>) {
        let previous = self.bound.insert(param, ty);
        self.undo.push((param, previous));
    }

    /// Keeps the bindings `fits` makes only if it holds.
    fn attempt(&mut self, fits: impl FnOnce(&mut Self) -> bool) -> bool {
        self.undo.clear();
        let holds = fits(self);
        if !holds {
            while let Some((param, previous)) = self.undo.pop() {
                match previous {
                    Some(previous) => self.bound.insert(param, previous),
                    None => self.bound.remove(&param),
                };
            }
        }
        holds
    }

    /// Whether a value of type `a` may stand where one of type `b` is expected.
    pub fn assignable(&mut self, a: &Ty<'s>, b: &Ty<'s>) -> bool {
        self.attempt(|mapping| mapping.fits(a, b))
    }

    pub fn all_assignable(&mut self, a: &[Ty<'s>], b: &[Ty<'s>]) -> bool {
        self.attempt(|mapping| mapping.all_fit(a, b))
    }

    fn all_fit(&mut self, a: &[Ty<'s>], b: &[Ty<'s>]) -> bool {
        a.len() == b.len() && a.iter().zip(b).all(|(a, b)| self.fits(a, b))
    }

    fn fits(&mut self, a: &Ty<'s>, b: &Ty<'s>) -> bool {
        if self.exhausted() {
            return true;
        }
        if let Ty::Param(param) = b {
            let (valid, bound) = self.stands_for(a, *param);
            if valid || bound {
                return valid;
            }
        }
        if let Ty::Param(param) = a {
            return self.stands_for(b, *param).0;
        }
        if a.is_dyn_or_error() || b.is_dyn_or_error() {
            return true;
        }
        match (a, b) {
            (Ty::Null, other) | (other, Ty::Null) => nullable(other),
            (Ty::Compound(Head::Type, _), Ty::Compound(Head::Type, _)) => {
                match (a.parts(), b.parts()) {
                    (_, []) => true,
                    ([], _) => false,
                    (a, b) if a[0].has_param() || b[0].has_param() => self.fits(&a[0], &b[0]),
                    // `type(1) == type('a')` is a comparison like any other.
                    _ => true,
                }
            }
            (Ty::Compound(head, _), Ty::Compound(other, _)) => {
                head == other && self.all_fit(a.parts(), b.parts())
            }
            _ => a == b,
        }
    }

    /// Whether the parameter can stand for the type, and whether it stood for one before.
    fn stands_for(&mut self, ty: &Ty<'s>, param: Param) -> (bool, bool) {
        if *ty == Ty::Param(param) {
            return (true, true);
        }
        if let Some(known) = self.bound.get(&param).cloned() {
            if *ty == known {
                return (true, true);
            }
            if !self.fits(ty, &known) {
                return (false, true);
            }
            let general = most_general(ty, &known);
            if self.free_of(param, &general) {
                self.bind(param, general);
            }
            return (true, true);
        }
        if self.free_of(param, ty) {
            self.bind(param, ty.clone());
            return (true, false);
        }
        (false, false)
    }

    /// Whether the parameter is no part of the type.
    fn free_of(&mut self, param: Param, within: &Ty<'s>) -> bool {
        if self.exhausted() {
            return false;
        }
        match within {
            Ty::Param(other) if *other == param => false,
            Ty::Param(other) => match self.bound.get(other).cloned() {
                Some(bound) => self.free_of(param, &bound),
                None => true,
            },
            _ => within.parts().iter().all(|part| self.free_of(param, part)),
        }
    }

    /// The type with what its parameters stand for in their place.
    pub fn substitute(&mut self, ty: &Ty<'s>) -> Ty<'s> {
        self.replace(ty, false)
    }

    /// As [`Self::substitute`], with `dyn` for parameters that stand for nothing.
    pub fn resolve(&mut self, ty: &Ty<'s>) -> Ty<'s> {
        self.replace(ty, true)
    }

    fn replace(&mut self, ty: &Ty<'s>, free_to_dyn: bool) -> Ty<'s> {
        if self.exhausted() {
            return Ty::Dyn;
        }
        match ty {
            Ty::Param(param) => match self.bound.get(param).cloned() {
                Some(bound) => self.replace(&bound, free_to_dyn),
                None if free_to_dyn => Ty::Dyn,
                None => ty.clone(),
            },
            Ty::Compound(head, _) => {
                let parts = ty.parts();
                let parts = parts.iter().map(|part| self.replace(part, free_to_dyn));
                Ty::with(*head, parts.collect())
            }
            _ => ty.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Param = Param::Declared("T");
    const R: Param = Param::Declared("R");
    const K: Param = Param::Declared("K");
    const V: Param = Param::Declared("V");

    fn of(ty: Ty<'static>) -> Ty<'static> {
        Ty::type_of(ty)
    }

    fn plain() -> Ty<'static> {
        Ty::with(Head::Type, Vec::new())
    }

    type Bound = Vec<(Param, Ty<'static>)>;

    /// The table of cel-go's `TestIsAssignable_TypeType` (v0.33.4): from, to, what is
    /// bound before, and what is bound after if they fit.
    #[test]
    fn types_of_types() {
        use Ty::{Dyn, Int, String, Uint};
        let param = Ty::Param;
        let cases: Vec<(Ty<'static>, Ty<'static>, Bound, Option<Bound>)> = vec![
            (plain(), plain(), vec![], Some(vec![])),
            (of(Int), plain(), vec![], Some(vec![])),
            (plain(), of(Int), vec![], None),
            (of(Int), of(String), vec![], Some(vec![])),
            (of(String), of(Int), vec![], Some(vec![])),
            (
                of(Ty::map(Int, Uint)),
                of(Ty::map(Dyn, Dyn)),
                vec![],
                Some(vec![]),
            ),
            (of(Ty::list(Int)), of(Ty::list(Dyn)), vec![], Some(vec![])),
            (of(Int), of(param(T)), vec![], Some(vec![(T, Int)])),
            (of(param(T)), of(Int), vec![], Some(vec![(T, Int)])),
            (
                of(param(T)),
                of(of(param(R))),
                vec![],
                Some(vec![(T, of(param(R)))]),
            ),
            (of(of(Int)), of(of(param(T))), vec![], Some(vec![(T, Int)])),
            (
                of(Ty::list(Int)),
                of(Ty::list(param(T))),
                vec![],
                Some(vec![(T, Int)]),
            ),
            (
                of(Ty::map(String, Int)),
                of(Ty::map(param(K), param(V))),
                vec![],
                Some(vec![(K, String), (V, Int)]),
            ),
            (
                of(Ty::optional(Int)),
                of(Ty::optional(param(T))),
                vec![],
                Some(vec![(T, Int)]),
            ),
            (of(Ty::list(param(T))), of(Int), vec![], None),
            (of(param(T)), of(Int), vec![(T, String)], None),
            (of(param(T)), of(of(param(T))), vec![], None),
            (of(Ty::map(String, param(T))), of(param(T)), vec![], None),
            (of(param(T)), of(Ty::map(String, param(T))), vec![], None),
            (
                of(Ty::map(param(T), Int)),
                of(Ty::map(String, String)),
                vec![],
                None,
            ),
            (
                of(param(R)),
                of(of(param(T))),
                vec![(T, of(param(R)))],
                None,
            ),
        ];
        for (from, to, before, after) in cases {
            let mut mapping = Mapping::default();
            for (param, ty) in &before {
                mapping.bind(*param, ty.clone());
            }
            let fits = mapping.assignable(&from, &to);
            assert_eq!(fits, after.is_some(), "{from} to {to}");
            let expected: HashMap<_, _> = after.unwrap_or(before).into_iter().collect();
            assert_eq!(mapping.bound, expected, "{from} to {to}");
        }
    }

    /// The table of cel-go's `TestIsEqualOrLessSpecific_TypeType` (v0.33.4).
    #[test]
    fn less_known_types_of_types() {
        for (a, b, less) in [
            (of(Ty::Dyn), of(Ty::Int), true),
            (of(Ty::Int), of(Ty::Dyn), false),
            (of(Ty::Int), of(Ty::Int), true),
            (of(Ty::Param(T)), of(Ty::Int), true),
            (plain(), of(Ty::Int), true),
            (of(Ty::Int), plain(), false),
        ] {
            assert_eq!(less_specific(&a, &b), less, "{a} and {b}");
        }
    }

    #[test]
    fn null_stands_for_what_is_not_a_scalar_or_an_aggregate() {
        let fits = |ty: Ty<'static>| {
            let mut mapping = Mapping::default();
            let there = mapping.assignable(&Ty::Null, &ty);
            assert_eq!(there, mapping.assignable(&ty, &Ty::Null), "{ty}");
            there
        };
        for ty in [
            Ty::Null,
            Ty::Dyn,
            Ty::Timestamp,
            Ty::Duration,
            Ty::open_object("Object"),
            Ty::optional(Ty::Int),
        ] {
            assert!(fits(ty));
        }
        for ty in [Ty::Int, Ty::String, Ty::Bool, Ty::list(Ty::Dyn), plain()] {
            assert!(!fits(ty));
        }
    }

    #[test]
    fn types_that_double_do_not_take_forever() {
        let mut mapping = Mapping::default();
        for number in 0..200 {
            let next = Ty::Param(Param::Fresh(number + 1));
            mapping.bind(Param::Fresh(number), Ty::map(next.clone(), next));
        }
        mapping.resolve(&Ty::Param(Param::Fresh(0)));
        assert!(mapping.steps <= MAX_STEPS + 400);
    }
}
