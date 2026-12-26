//! What every function takes and returns: the declarations of cel-go's libraries and of
//! the Kubernetes ones, for the implementations in [`crate::functions`].

use std::collections::HashMap;
use std::sync::LazyLock;

use crate::functions::Libraries;
use crate::types::Sig::{
    self, A, B, Bool, Bytes, Double, Duration, Dyn, Hidden, Int, List, Map, Opaque, Optional,
    String, T, Timestamp, Type, Uint,
};

/// One way to call a function. The arguments start with the receiver of a member call.
#[derive(Debug)]
pub(crate) struct Overload {
    pub args: Vec<Sig>,
    pub result: Sig,
}

/// The ways to call a function, by call style.
#[derive(Debug, Default)]
pub(crate) struct Overloads {
    pub global: Vec<Overload>,
    pub member: Vec<Overload>,
}

/// The overloads of a function, in the order they are tried; `None` for a name that no
/// function has.
pub(crate) fn find(name: &str, libraries: Libraries) -> Option<&'static Overloads> {
    let optional = |table: &'static Table, enabled: bool| table.get(name).filter(|_| enabled);
    CORE.get(name)
        .or_else(|| optional(&AUTHZ, libraries.authz))
        .or_else(|| optional(&JSON_PATCH, libraries.jsonpatch))
}

pub(crate) const IP: Sig = Opaque("net.IP");
pub(crate) const CIDR: Sig = Opaque("net.CIDR");
pub(crate) const QUANTITY: Sig = Hidden("kubernetes.Quantity");
pub(crate) const SEMVER: Sig = Hidden("kubernetes.Semver");
pub(crate) const URL: Sig = Hidden("kubernetes.URL");
pub(crate) const FORMAT: Sig = Hidden("kubernetes.NamedFormat");
pub(crate) const AUTHORIZER: Sig = Hidden("kubernetes.authorization.Authorizer");
const PATH_CHECK: Sig = Hidden("kubernetes.authorization.PathCheck");
const GROUP_CHECK: Sig = Hidden("kubernetes.authorization.GroupCheck");
pub(crate) const RESOURCE_CHECK: Sig = Hidden("kubernetes.authorization.ResourceCheck");
const DECISION: Sig = Hidden("kubernetes.authorization.Decision");

/// The objects whose comparison is one step, whatever they hold.
pub(crate) const COMPARED_AT_ONCE: [Sig; 7] = [
    QUANTITY,
    SEMVER,
    AUTHORIZER,
    PATH_CHECK,
    GROUP_CHECK,
    RESOURCE_CHECK,
    DECISION,
];

const LIST_A: Sig = List(&A);
const LIST_T: Sig = List(&T);
const LIST_DYN: Sig = List(&Dyn);
const LIST_STRING: Sig = List(&String);
const LIST_OPTIONAL: Sig = List(&Optional(&A));
const MAP_AB: Sig = Map(&A, &B);
const OPTIONAL_A: Sig = Optional(&A);
const OPTIONAL_B: Sig = Optional(&B);

/// What orders: the type and a list of it.
const COMPARABLE: [(Sig, Sig); 8] = [
    (Int, List(&Int)),
    (Uint, List(&Uint)),
    (Double, List(&Double)),
    (Bool, List(&Bool)),
    (Duration, List(&Duration)),
    (Timestamp, List(&Timestamp)),
    (String, List(&String)),
    (Bytes, List(&Bytes)),
];

/// What adds up from nothing.
const SUMMABLE: [(Sig, Sig); 4] = [
    (Int, List(&Int)),
    (Uint, List(&Uint)),
    (Double, List(&Double)),
    (Duration, List(&Duration)),
];

/// The operands of `<` and the like.
const COMPARED: [(Sig, Sig); 14] = [
    (Bool, Bool),
    (Int, Int),
    (Int, Double),
    (Int, Uint),
    (Uint, Uint),
    (Uint, Double),
    (Uint, Int),
    (Double, Double),
    (Double, Int),
    (Double, Uint),
    (String, String),
    (Bytes, Bytes),
    (Timestamp, Timestamp),
    (Duration, Duration),
];

type Declaration = (&'static str, &'static [Sig], Sig);

const GLOBAL: &[Declaration] = &[
    // Operators.
    ("_&&_", &[Bool, Bool], Bool),
    ("_||_", &[Bool, Bool], Bool),
    ("!_", &[Bool], Bool),
    ("@not_strictly_false", &[Bool], Bool),
    ("_?_:_", &[Bool, A, A], A),
    ("_==_", &[A, A], Bool),
    ("_!=_", &[A, A], Bool),
    ("_+_", &[Bytes, Bytes], Bytes),
    ("_+_", &[Double, Double], Double),
    ("_+_", &[Duration, Duration], Duration),
    ("_+_", &[Duration, Timestamp], Timestamp),
    ("_+_", &[Timestamp, Duration], Timestamp),
    ("_+_", &[Int, Int], Int),
    ("_+_", &[LIST_A, LIST_A], LIST_A),
    ("_+_", &[String, String], String),
    ("_+_", &[Uint, Uint], Uint),
    ("_-_", &[Double, Double], Double),
    ("_-_", &[Duration, Duration], Duration),
    ("_-_", &[Int, Int], Int),
    ("_-_", &[Timestamp, Duration], Timestamp),
    ("_-_", &[Timestamp, Timestamp], Duration),
    ("_-_", &[Uint, Uint], Uint),
    ("_*_", &[Double, Double], Double),
    ("_*_", &[Int, Int], Int),
    ("_*_", &[Uint, Uint], Uint),
    ("_/_", &[Double, Double], Double),
    ("_/_", &[Int, Int], Int),
    ("_/_", &[Uint, Uint], Uint),
    ("_%_", &[Int, Int], Int),
    ("_%_", &[Uint, Uint], Uint),
    ("-_", &[Double], Double),
    ("-_", &[Int], Int),
    ("_[_]", &[LIST_A, Int], A),
    ("_[_]", &[MAP_AB, A], B),
    ("_[_]", &[Optional(&LIST_A), Int], OPTIONAL_A),
    ("_[_]", &[Optional(&MAP_AB), A], OPTIONAL_B),
    ("_[?_]", &[LIST_A, Int], OPTIONAL_A),
    ("_[?_]", &[Optional(&LIST_A), Int], OPTIONAL_A),
    ("_[?_]", &[MAP_AB, A], OPTIONAL_B),
    ("_[?_]", &[Optional(&MAP_AB), A], OPTIONAL_B),
    ("@in", &[A, LIST_A], Bool),
    ("@in", &[A, MAP_AB], Bool),
    // The standard library.
    ("size", &[Bytes], Int),
    ("size", &[LIST_A], Int),
    ("size", &[MAP_AB], Int),
    ("size", &[String], Int),
    ("type", &[A], Type(&A)),
    ("dyn", &[A], Dyn),
    ("bool", &[Bool], Bool),
    ("bool", &[String], Bool),
    ("bytes", &[Bytes], Bytes),
    ("bytes", &[String], Bytes),
    ("double", &[Double], Double),
    ("double", &[Int], Double),
    ("double", &[String], Double),
    ("double", &[Uint], Double),
    ("duration", &[Duration], Duration),
    ("duration", &[String], Duration),
    ("int", &[Int], Int),
    ("int", &[Double], Int),
    ("int", &[Duration], Int),
    ("int", &[String], Int),
    ("int", &[Timestamp], Int),
    ("int", &[Uint], Int),
    ("string", &[String], String),
    ("string", &[Bool], String),
    ("string", &[Bytes], String),
    ("string", &[Double], String),
    ("string", &[Duration], String),
    ("string", &[Int], String),
    ("string", &[Timestamp], String),
    ("string", &[Uint], String),
    ("string", &[IP], String),
    ("string", &[CIDR], String),
    ("timestamp", &[Timestamp], Timestamp),
    ("timestamp", &[Int], Timestamp),
    ("timestamp", &[String], Timestamp),
    ("uint", &[Uint], Uint),
    ("uint", &[Double], Uint),
    ("uint", &[Int], Uint),
    ("uint", &[String], Uint),
    ("matches", &[String, String], Bool),
    // Optional values.
    ("optional.of", &[A], OPTIONAL_A),
    ("optional.ofNonZeroValue", &[A], OPTIONAL_A),
    ("optional.none", &[], OPTIONAL_A),
    ("optional.unwrap", &[LIST_OPTIONAL], LIST_A),
    // Extensions.
    ("strings.quote", &[String], String),
    ("lists.range", &[Int], List(&Int)),
    ("sets.contains", &[LIST_T, LIST_T], Bool),
    ("sets.equivalent", &[LIST_T, LIST_T], Bool),
    ("sets.intersects", &[LIST_T, LIST_T], Bool),
    ("cel.@mapInsert", &[MAP_AB, A, B], MAP_AB),
    ("cel.@mapInsert", &[MAP_AB, MAP_AB], MAP_AB),
    // Kubernetes.
    ("url", &[String], URL),
    ("isURL", &[String], Bool),
    ("ip", &[String], IP),
    ("isIP", &[String], Bool),
    ("ip.isCanonical", &[String], Bool),
    ("cidr", &[String], CIDR),
    ("isCIDR", &[String], Bool),
    ("quantity", &[String], QUANTITY),
    ("isQuantity", &[String], Bool),
    ("sign", &[QUANTITY], Int),
    ("semver", &[String], SEMVER),
    ("semver", &[String, Bool], SEMVER),
    ("isSemver", &[String], Bool),
    ("isSemver", &[String, Bool], Bool),
    ("format.named", &[String], Optional(&FORMAT)),
    ("format.dns1123Label", &[], FORMAT),
    ("format.dns1123Subdomain", &[], FORMAT),
    ("format.dns1035Label", &[], FORMAT),
    ("format.qualifiedName", &[], FORMAT),
    ("format.dns1123LabelPrefix", &[], FORMAT),
    ("format.dns1123SubdomainPrefix", &[], FORMAT),
    ("format.dns1035LabelPrefix", &[], FORMAT),
    ("format.labelValue", &[], FORMAT),
    ("format.uri", &[], FORMAT),
    ("format.uuid", &[], FORMAT),
    ("format.byte", &[], FORMAT),
    ("format.date", &[], FORMAT),
    ("format.datetime", &[], FORMAT),
];

const MEMBER: &[Declaration] = &[
    ("size", &[Bytes], Int),
    ("size", &[LIST_A], Int),
    ("size", &[MAP_AB], Int),
    ("size", &[String], Int),
    ("contains", &[String, String], Bool),
    ("startsWith", &[String, String], Bool),
    ("endsWith", &[String, String], Bool),
    ("matches", &[String, String], Bool),
    ("getHours", &[Duration], Int),
    ("getMinutes", &[Duration], Int),
    ("getSeconds", &[Duration], Int),
    ("getMilliseconds", &[Duration], Int),
    // Optional values.
    ("value", &[OPTIONAL_A], A),
    ("hasValue", &[OPTIONAL_A], Bool),
    ("or", &[OPTIONAL_A, OPTIONAL_A], OPTIONAL_A),
    ("orValue", &[OPTIONAL_A, A], A),
    ("unwrapOpt", &[LIST_OPTIONAL], LIST_A),
    ("first", &[LIST_A], OPTIONAL_A),
    ("last", &[LIST_A], OPTIONAL_A),
    // Strings.
    ("charAt", &[String, Int], String),
    ("indexOf", &[String, String], Int),
    ("indexOf", &[String, String, Int], Int),
    ("lastIndexOf", &[String, String], Int),
    ("lastIndexOf", &[String, String, Int], Int),
    ("lowerAscii", &[String], String),
    ("upperAscii", &[String], String),
    ("replace", &[String, String, String], String),
    ("replace", &[String, String, String, Int], String),
    ("split", &[String, String], LIST_STRING),
    ("split", &[String, String, Int], LIST_STRING),
    ("substring", &[String, Int], String),
    ("substring", &[String, Int, Int], String),
    ("trim", &[String], String),
    ("format", &[String, LIST_DYN], String),
    ("join", &[LIST_STRING], String),
    ("join", &[LIST_STRING, String], String),
    ("find", &[String, String], String),
    ("findAll", &[String, String], LIST_STRING),
    ("findAll", &[String, String, Int], LIST_STRING),
    // Lists.
    ("slice", &[LIST_T, Int, Int], LIST_T),
    ("flatten", &[List(&LIST_T)], LIST_T),
    ("flatten", &[LIST_DYN, Int], LIST_DYN),
    ("distinct", &[LIST_T], LIST_T),
    ("reverse", &[LIST_T], LIST_T),
    ("indexOf", &[LIST_A, A], Int),
    ("lastIndexOf", &[LIST_A, A], Int),
    ("includes", &[Dyn, Dyn], Bool),
    // Kubernetes.
    ("getScheme", &[URL], String),
    ("getHost", &[URL], String),
    ("getHostname", &[URL], String),
    ("getPort", &[URL], String),
    ("getEscapedPath", &[URL], String),
    ("getQuery", &[URL], Map(&String, &LIST_STRING)),
    ("family", &[IP], Int),
    ("isUnspecified", &[IP], Bool),
    ("isLoopback", &[IP], Bool),
    ("isLinkLocalMulticast", &[IP], Bool),
    ("isLinkLocalUnicast", &[IP], Bool),
    ("isGlobalUnicast", &[IP], Bool),
    ("containsIP", &[CIDR, String], Bool),
    ("containsIP", &[CIDR, IP], Bool),
    ("containsCIDR", &[CIDR, String], Bool),
    ("containsCIDR", &[CIDR, CIDR], Bool),
    ("ip", &[CIDR], IP),
    ("prefixLength", &[CIDR], Int),
    ("masked", &[CIDR], CIDR),
    ("isMask", &[CIDR], Bool),
    ("isInteger", &[QUANTITY], Bool),
    ("asInteger", &[QUANTITY], Int),
    ("asApproximateFloat", &[QUANTITY], Double),
    ("add", &[QUANTITY, QUANTITY], QUANTITY),
    ("add", &[QUANTITY, Int], QUANTITY),
    ("sub", &[QUANTITY, QUANTITY], QUANTITY),
    ("sub", &[QUANTITY, Int], QUANTITY),
    ("isGreaterThan", &[QUANTITY, QUANTITY], Bool),
    ("isGreaterThan", &[SEMVER, SEMVER], Bool),
    ("isLessThan", &[QUANTITY, QUANTITY], Bool),
    ("isLessThan", &[SEMVER, SEMVER], Bool),
    ("compareTo", &[QUANTITY, QUANTITY], Int),
    ("compareTo", &[SEMVER, SEMVER], Int),
    ("major", &[SEMVER], Int),
    ("minor", &[SEMVER], Int),
    ("patch", &[SEMVER], Int),
    ("validate", &[FORMAT, String], Optional(&LIST_STRING)),
];

const AUTHZ_MEMBER: &[Declaration] = &[
    ("path", &[AUTHORIZER, String], PATH_CHECK),
    ("group", &[AUTHORIZER, String], GROUP_CHECK),
    ("serviceAccount", &[AUTHORIZER, String, String], AUTHORIZER),
    ("resource", &[GROUP_CHECK, String], RESOURCE_CHECK),
    ("subresource", &[RESOURCE_CHECK, String], RESOURCE_CHECK),
    ("namespace", &[RESOURCE_CHECK, String], RESOURCE_CHECK),
    ("name", &[RESOURCE_CHECK, String], RESOURCE_CHECK),
    ("fieldSelector", &[RESOURCE_CHECK, String], RESOURCE_CHECK),
    ("labelSelector", &[RESOURCE_CHECK, String], RESOURCE_CHECK),
    ("check", &[PATH_CHECK, String], DECISION),
    ("check", &[RESOURCE_CHECK, String], DECISION),
    ("errored", &[DECISION], Bool),
    ("error", &[DECISION], String),
    ("allowed", &[DECISION], Bool),
    ("reason", &[DECISION], String),
];

const JSON_PATCH_GLOBAL: &[Declaration] = &[("jsonpatch.escapeKey", &[String], String)];

/// Parts of a time, each with and without a time zone.
const TIMESTAMP_PARTS: [&str; 10] = [
    "getFullYear",
    "getMonth",
    "getDayOfYear",
    "getDate",
    "getDayOfMonth",
    "getDayOfWeek",
    "getHours",
    "getMinutes",
    "getSeconds",
    "getMilliseconds",
];

type Table = HashMap<&'static str, Overloads>;

fn table(global: &[Declaration], member: &[Declaration]) -> Table {
    let mut table = Table::new();
    let overload = |args: &[Sig], result: Sig| Overload {
        args: args.to_vec(),
        result,
    };
    for (name, args, result) in global {
        let overloads = table.entry(*name).or_default();
        overloads.global.push(overload(args, *result));
    }
    for (name, args, result) in member {
        let overloads = table.entry(*name).or_default();
        overloads.member.push(overload(args, *result));
    }
    table
}

static CORE: LazyLock<Table> = LazyLock::new(|| {
    let mut table = table(GLOBAL, MEMBER);
    let mut member = |name: &'static str, args: Vec<Sig>, result: Sig| {
        let overloads = table.entry(name).or_default();
        overloads.member.push(Overload { args, result });
    };
    for name in TIMESTAMP_PARTS {
        member(name, vec![Timestamp], Int);
        member(name, vec![Timestamp, String], Int);
    }
    for (item, list) in COMPARABLE {
        member("isSorted", vec![list], Bool);
        member("min", vec![list], item);
        member("max", vec![list], item);
        member("sort", vec![list], list);
        member("@sortByAssociatedKeys", vec![LIST_T, list], LIST_T);
    }
    for (item, list) in SUMMABLE {
        member("sum", vec![list], item);
    }
    for name in ["_<_", "_<=_", "_>_", "_>=_"] {
        let overloads = table.entry(name).or_default();
        overloads
            .global
            .extend(COMPARED.map(|(left, right)| Overload {
                args: vec![left, right],
                result: Bool,
            }));
    }
    table
});

static AUTHZ: LazyLock<Table> = LazyLock::new(|| table(&[], AUTHZ_MEMBER));

static JSON_PATCH: LazyLock<Table> = LazyLock::new(|| table(JSON_PATCH_GLOBAL, &[]));

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::BUILT_IN;
    use crate::functions::{self, Known};

    const ALL: Libraries = Libraries {
        authz: true,
        jsonpatch: true,
    };

    fn declared() -> impl Iterator<Item = (&'static str, bool, usize)> {
        [&CORE, &AUTHZ, &JSON_PATCH].into_iter().flat_map(|table| {
            table.iter().flat_map(|(name, overloads)| {
                let global = overloads.global.iter();
                let global = global.map(move |o| (*name, false, o.args.len()));
                let member = overloads.member.iter();
                let member = member.map(move |o| (*name, true, o.args.len()));
                global.chain(member)
            })
        })
    }

    #[test]
    fn every_declaration_has_an_implementation() {
        for (name, member, args) in declared() {
            if !BUILT_IN.contains(&name) {
                let known = functions::known(name, member, args, ALL);
                assert_eq!(
                    known,
                    Known::Yes,
                    "{name}, member: {member}, {args} arguments"
                );
            }
        }
    }

    #[test]
    fn every_implementation_is_declared() {
        // Documented as a member, declared as a function: what was stored with the one
        // stays, what is new uses the other.
        let undeclared = [("sign", true, 1)];
        for (name, member, arity) in functions::signatures() {
            for args in arity {
                if undeclared.contains(&(name, member, args)) {
                    continue;
                }
                assert!(
                    declared().any(|declared| declared == (name, member, args)),
                    "{name}, member: {member}, {args} arguments"
                );
            }
        }
    }
}
