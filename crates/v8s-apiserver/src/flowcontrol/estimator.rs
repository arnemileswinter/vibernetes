//! What a request is taken to cost before it runs: the seats it holds while it runs,
//! and the seats it goes on holding for a while after, for the work its change causes
//! in the watches that see it.
//!
//! A list costs by the objects it has to go through, a write by the watches it wakes.
//! Everything else costs one seat.

use std::time::Duration;

use crate::query;
use crate::request_info::RequestInfo;

/// The most seats one request holds.
pub(super) const MAX_SEATS: usize = 10;
const OBJECTS_PER_SEAT: u64 = 100;
const WATCHES_PER_SEAT: usize = 10;
/// What one seat's worth of watches is taken to need for an event.
const EVENT_DURATION: Duration = Duration::from_millis(5);

/// What the server holds that makes a request cheap or dear.
pub trait Load {
    /// The stored objects of the request's resource. `None` for a resource this server
    /// does not store.
    fn objects(&self, info: &RequestInfo) -> Option<u64>;
    /// The watches that see a change the request makes.
    fn watchers(&self, info: &RequestInfo) -> usize;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Work {
    /// Seats held while the request runs.
    pub initial: usize,
    /// Seats held for `linger` after the request ended.
    pub after: usize,
    pub linger: Duration,
}

impl Work {
    pub const ONE: Self = Self {
        initial: 1,
        after: 0,
        linger: Duration::ZERO,
    };

    /// The seats the request takes: the most it holds at any time.
    #[must_use]
    pub fn seats(&self) -> usize {
        self.initial.max(self.after)
    }

    /// The same work after the request on at most `most` seats: fewer seats for longer.
    #[must_use]
    pub(super) fn lingering_on(self, most: usize) -> Self {
        let most = most.max(1);
        if self.after <= most {
            return self;
        }
        Self {
            after: most,
            linger: self.linger.mul_f64(ratio(self.after, most)),
            ..self
        }
    }

    /// The work on at most `most` seats at any time.
    #[must_use]
    pub(super) fn narrowed(self, most: usize) -> Self {
        Self {
            initial: self.initial.min(most.max(1)),
            ..self.lingering_on(most)
        }
    }

    /// Seat-seconds after the request.
    pub(super) fn lingering(&self) -> f64 {
        ratio(self.after, 1) * self.linger.as_secs_f64()
    }
}

fn ratio(of: usize, by: usize) -> f64 {
    f64::from(u32::try_from(of).unwrap_or(u32::MAX)) / f64::from(u32::try_from(by).unwrap_or(1))
}

fn of_seats(initial: usize) -> Work {
    Work {
        initial,
        ..Work::ONE
    }
}

/// The list options that decide what a list has to go through.
#[derive(Debug)]
struct Listing {
    limit: u64,
    resource_version: String,
    resource_version_match: String,
    continues: bool,
    send_initial_events: bool,
}

impl Listing {
    /// `None` when the options do not parse; the request will be refused later.
    fn parse(query: &str) -> Option<Self> {
        let first = |key| query::values(query, key).next();
        let limit = match first("limit") {
            Some(limit) => u64::try_from(limit.parse::<i64>().ok()?).unwrap_or(0),
            None => 0,
        };
        let send_initial_events = match first("sendInitialEvents").as_deref() {
            Some("true" | "1" | "t" | "T" | "TRUE" | "True") => true,
            Some("false" | "0" | "f" | "F" | "FALSE" | "False" | "") | None => false,
            Some(_) => return None,
        };
        let text = |key| {
            first(key)
                .map(std::borrow::Cow::into_owned)
                .unwrap_or_default()
        };
        Some(Self {
            limit,
            resource_version: text("resourceVersion"),
            resource_version_match: text("resourceVersionMatch"),
            continues: first("continue").is_some_and(|token| !token.is_empty()),
            send_initial_events,
        })
    }

    fn version_is_unset(&self) -> bool {
        self.resource_version.is_empty() || self.resource_version == "0"
    }

    /// Whether the list reads an exact past state page by page, instead of whatever
    /// state is at hand.
    fn reads_exact_state(&self) -> bool {
        match self.resource_version_match.as_str() {
            "NotOlderThan" => false,
            "" => self.continues || (self.limit > 0 && !self.version_is_unset()),
            _ => true,
        }
    }
}

fn list(info: &RequestInfo, query: &str, load: &dyn Load) -> Work {
    let Some(listing) = Listing::parse(query) else {
        return of_seats(MAX_SEATS);
    };
    let watch = info.verb == "watch";
    // A watch that starts at a version it names sends no objects first.
    if watch && !listing.send_initial_events && !listing.version_is_unset() {
        return Work::ONE;
    }
    let Some(stored) = load.objects(info) else {
        return Work::ONE;
    };
    let limit = if listing.limit > 0 && listing.limit < stored {
        listing.limit
    } else {
        stored
    };
    let selects = !info.field_selector.is_empty() || !info.label_selector.is_empty();
    let objects = if !info.name.is_empty() {
        1
    } else if watch || !listing.reads_exact_state() {
        stored
    } else if selects {
        stored.saturating_add(limit)
    } else {
        limit.saturating_mul(2)
    };
    let seats = objects
        .div_ceil(OBJECTS_PER_SEAT)
        .clamp(1, MAX_SEATS as u64);
    of_seats(usize::try_from(seats).unwrap_or(MAX_SEATS))
}

fn write(info: &RequestInfo, load: &dyn Load) -> Work {
    // A token is made, not stored: no watch sees it.
    if info.resource == "serviceaccounts" && info.subresource == "token" {
        return Work::ONE;
    }
    let watchers = load.watchers(info);
    if watchers < WATCHES_PER_SEAT {
        return Work::ONE;
    }
    Work {
        initial: 1,
        after: watchers.div_ceil(WATCHES_PER_SEAT),
        linger: EVENT_DURATION,
    }
    .lingering_on(MAX_SEATS)
}

/// The work of a request, from its verb, its list options in `query` and what the
/// server holds.
#[must_use]
pub fn estimate(info: &RequestInfo, query: &str, load: &dyn Load) -> Work {
    if !info.is_resource_request {
        return Work::ONE;
    }
    match info.verb.as_str() {
        "list" | "watch" => list(info, query, load),
        "create" | "update" | "patch" | "delete" => write(info, load),
        _ => Work::ONE,
    }
}

#[cfg(test)]
mod tests {
    use http::Method;

    use super::*;

    struct Holding {
        objects: Option<u64>,
        watchers: usize,
    }

    impl Load for Holding {
        fn objects(&self, _: &RequestInfo) -> Option<u64> {
            self.objects
        }

        fn watchers(&self, _: &RequestInfo) -> usize {
            self.watchers
        }
    }

    fn seats(method: &Method, path: &str, query: &str, objects: Option<u64>) -> usize {
        let info = RequestInfo::resolve(method, path, Some(query)).unwrap();
        let load = Holding {
            objects,
            watchers: 0,
        };
        let work = estimate(&info, query, &load);
        assert_eq!((work.after, work.linger), (0, Duration::ZERO));
        work.initial
    }

    const PODS: &str = "/api/v1/namespaces/default/pods";

    #[test]
    fn a_list_costs_by_the_objects_it_goes_through() {
        let list = |query, objects| seats(&Method::GET, PODS, query, Some(objects));
        assert_eq!(list("", 0), 1);
        assert_eq!(list("", 100), 1);
        assert_eq!(list("", 101), 2);
        assert_eq!(list("", 799), 8);
        assert_eq!(list("", 5000), 10);
        // Whatever state is at hand is gone through whole, whatever the page size.
        assert_eq!(list("limit=50", 799), 8);
        assert_eq!(list("resourceVersion=0&limit=50", 799), 8);
        assert_eq!(
            list("resourceVersion=7&resourceVersionMatch=NotOlderThan", 799),
            8
        );
        // An exact state is read a page at a time: twice the page,
        assert_eq!(list("resourceVersion=7&limit=50", 799), 1);
        assert_eq!(list("resourceVersion=7&limit=150", 799), 3);
        assert_eq!(list("continue=abc&limit=150", 799), 3);
        assert_eq!(list("resourceVersion=7&resourceVersionMatch=Exact", 399), 8);
        // or everything and a page where a selector has to look at each object.
        assert_eq!(
            list("resourceVersion=7&limit=150&labelSelector=a%3Db", 799),
            10
        );
        assert_eq!(
            list(
                "resourceVersion=7&limit=50&fieldSelector=spec.nodeName%3Dn",
                399
            ),
            5
        );
    }

    #[test]
    fn what_reads_one_object_or_none_costs_one_seat() {
        let named = "fieldSelector=metadata.name%3Dweb";
        assert_eq!(seats(&Method::GET, PODS, named, Some(5000)), 1);
        assert_eq!(
            seats(&Method::GET, &format!("{PODS}/web"), "", Some(5000)),
            1
        );
        // A resource this server does not store is somebody else's work.
        assert_eq!(seats(&Method::GET, PODS, "", None), 1);
        assert_eq!(seats(&Method::GET, "/healthz", "", Some(5000)), 1);
        assert_eq!(seats(&Method::DELETE, PODS, "", Some(5000)), 1);
    }

    #[test]
    fn a_watch_costs_as_the_list_it_starts_with() {
        let watch = |query| seats(&Method::GET, PODS, query, Some(799));
        assert_eq!(watch("watch=true"), 8);
        assert_eq!(watch("watch=true&resourceVersion=0"), 8);
        assert_eq!(watch("watch=true&resourceVersion=7"), 1);
        assert_eq!(
            watch("watch=true&resourceVersion=7&sendInitialEvents=true"),
            8
        );
    }

    #[test]
    fn list_options_that_do_not_parse_cost_the_most() {
        assert_eq!(seats(&Method::GET, PODS, "limit=many", Some(0)), MAX_SEATS);
        let query = "watch=true&sendInitialEvents=perhaps";
        assert_eq!(seats(&Method::GET, PODS, query, Some(0)), MAX_SEATS);
    }

    #[test]
    fn a_write_holds_seats_after_it_ended_by_the_watches_it_wakes() {
        let write = |method: &Method, path: &str, watchers| {
            let info = RequestInfo::resolve(method, path, None).unwrap();
            let load = Holding {
                objects: Some(0),
                watchers,
            };
            estimate(&info, "", &load)
        };
        assert_eq!(write(&Method::POST, PODS, 9), Work::ONE);
        let some = write(&Method::POST, PODS, 10);
        assert_eq!(
            (some.initial, some.after, some.linger),
            (1, 1, EVENT_DURATION)
        );
        let more = write(&Method::PUT, &format!("{PODS}/web"), 45);
        assert_eq!((more.after, more.linger), (5, EVENT_DURATION));
        // Beyond the most seats the same work takes longer.
        let many = write(&Method::DELETE, &format!("{PODS}/web"), 400);
        assert_eq!((many.after, many.linger), (10, EVENT_DURATION * 4));
        let token = "/api/v1/namespaces/default/serviceaccounts/default/token";
        assert_eq!(write(&Method::POST, token, 400), Work::ONE);
        assert_eq!(write(&Method::GET, &format!("{PODS}/web"), 400), Work::ONE);
    }

    #[test]
    fn work_fits_the_seats_there_are() {
        let work = Work {
            initial: 8,
            after: 10,
            linger: Duration::from_millis(20),
        };
        assert_eq!(work.seats(), 10);
        assert_eq!(work.narrowed(10), work);
        let narrow = work.narrowed(4);
        assert_eq!((narrow.initial, narrow.after), (4, 4));
        assert_eq!(narrow.linger, Duration::from_millis(50));
        let kept = work.lingering_on(5);
        assert_eq!((kept.initial, kept.after), (8, 5));
        assert_eq!(kept.linger, Duration::from_millis(40));
        assert_eq!(Work::ONE.narrowed(0), Work::ONE);
    }
}
