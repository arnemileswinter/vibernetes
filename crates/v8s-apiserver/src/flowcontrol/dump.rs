//! What the dispatcher holds, as tables for people who look for the reason a request
//! waits.

use std::sync::Arc;
use std::time::SystemTime;

use tokio::time::Instant;
use v8s_api::time::{Duration, MicroTime};

use super::{Asked, FlowControl, Grant, Work};

const PREFIX: &str = "/debug/api_priority_and_fairness/";
/// How the start of a request that has not started is written.
const NEVER: &str = "0001-01-01T00:00:00Z";
const LEAST_WIDTH: usize = 8;

/// Rows of the same number of cells, set in columns.
struct Table(Vec<Vec<String>>);

impl Table {
    fn new(header: &[&str]) -> Self {
        Self(vec![header.iter().map(ToString::to_string).collect()])
    }

    fn render(&self) -> String {
        let columns = self.0.first().map_or(0, Vec::len);
        // Every cell but the last of a row is followed by a comma and at least a space.
        let widths: Vec<usize> = (0..columns)
            .map(|column| {
                let cells = self.0.iter().filter_map(|row| row.get(column));
                let widest = cells.map(|cell| cell.chars().count() + 2).max();
                widest.unwrap_or_default().max(LEAST_WIDTH)
            })
            .collect();
        let mut out = String::new();
        for row in &self.0 {
            for (column, (cell, width)) in row.iter().zip(&widths).enumerate() {
                out.push_str(cell);
                if column + 1 < columns {
                    out.push(',');
                    out.extend(std::iter::repeat_n(' ', width - cell.chars().count() - 1));
                }
            }
            out.push('\n');
        }
        out
    }
}

fn seat_seconds(value: f64) -> String {
    format!("{value:.8}ss")
}

/// The time of day at which it was `at`.
fn clock(at: Instant) -> String {
    let past = SystemTime::now().checked_sub(at.elapsed());
    let since = past.and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok());
    let since = since.unwrap_or_default();
    let seconds = i64::try_from(since.as_secs()).unwrap_or_default();
    MicroTime::from_unix(seconds, since.subsec_nanos()).to_string()
}

/// Where a request is: the index of its queue, and its place in it while it waits.
struct Place {
    queue: Option<usize>,
    position: Option<usize>,
    started: Option<Instant>,
}

fn index(index: Option<usize>) -> String {
    index.map_or_else(|| "-1".to_owned(), |index| index.to_string())
}

fn request(level: &str, asked: &Asked, work: Work, place: &Place, details: bool) -> Vec<String> {
    let linger = Duration::try_from(work.linger).map_or_else(|_| String::new(), |d| d.to_string());
    let mut row = vec![
        level.to_owned(),
        asked.schema.to_string(),
        index(place.queue),
        index(place.position),
        asked.flow.clone(),
        clock(asked.arrived),
        work.initial.to_string(),
        work.after.to_string(),
        linger,
        place.started.map_or_else(|| NEVER.to_owned(), clock),
    ];
    if details {
        let info = &asked.info;
        let version = if info.api_group.is_empty() {
            info.api_version.clone()
        } else {
            format!("{}/{}", info.api_group, info.api_version)
        };
        row.extend([
            asked.user.clone(),
            info.verb.clone(),
            info.path.clone(),
            info.namespace.clone(),
            info.name.clone(),
            version,
            info.resource.clone(),
            info.subresource.clone(),
        ]);
    }
    row
}

impl FlowControl {
    /// The page at `path`, if it is one of the dispatcher's; with `details`, requests
    /// are told with who asks for what.
    #[must_use]
    pub fn dump(&self, path: &str, details: bool) -> Option<String> {
        let table = match path.strip_prefix(PREFIX)? {
            "dump_priority_levels" => self.levels(),
            "dump_queues" => self.queues(),
            "dump_requests" => self.requests(details),
            _ => return None,
        };
        Some(table.render())
    }

    fn levels(&self) -> Table {
        let mut table = Table::new(&[
            "PriorityLevelName",
            "ActiveQueues",
            "IsIdle",
            "IsQuiescing",
            "WaitingRequests",
            "ExecutingRequests",
            "DispatchedRequests",
            "RejectedRequests",
            "TimedoutRequests",
            "CancelledRequests",
        ]);
        for (name, level) in &self.shared.lock().levels {
            let waiting: Vec<usize> = (level.queues.standing())
                .map(|queue| queue.waiting.len())
                .collect();
            let active = waiting.iter().filter(|waiting| **waiting > 0).count();
            table.0.push(vec![
                name.to_string(),
                active.to_string(),
                level.queues.is_idle().to_string(),
                level.quiescing.to_string(),
                waiting.iter().sum::<usize>().to_string(),
                level.running.len().to_string(),
                level.totals.dispatched.to_string(),
                level.totals.rejected.to_string(),
                // A request that waited too long counts as cancelled.
                "0".to_owned(),
                level.totals.cancelled.to_string(),
            ]);
        }
        table
    }

    fn queues(&self) -> Table {
        let mut table = Table::new(&[
            "PriorityLevelName",
            "Index",
            "PendingRequests",
            "ExecutingRequests",
            "SeatsInUse",
            "NextDispatchR",
            "InitialSeatsSum",
            "MaxSeatsSum",
            "TotalWorkSum",
        ]);
        for (name, level) in &self.shared.lock().levels {
            for (index, queue) in level.queues.standing().enumerate() {
                let running = level.running.values();
                let running = running.filter(|(_, grant)| grant.queue == Some(index));
                let work = || queue.waiting.iter().map(|(_, work)| work);
                table.0.push(vec![
                    name.to_string(),
                    index.to_string(),
                    queue.waiting.len().to_string(),
                    running.count().to_string(),
                    queue.seats_in_use.to_string(),
                    seat_seconds(queue.next_dispatch),
                    work().map(|work| work.initial).sum::<usize>().to_string(),
                    work().map(Work::seats).sum::<usize>().to_string(),
                    seat_seconds(queue.work),
                ]);
            }
        }
        table
    }

    fn requests(&self, details: bool) -> Table {
        let mut header = vec![
            "PriorityLevelName",
            "FlowSchemaName",
            "QueueIndex",
            "RequestIndexInQueue",
            "FlowDistingsher",
            "ArriveTime",
            "InitialSeats",
            "FinalSeats",
            "AdditionalLatency",
            "StartTime",
        ];
        if details {
            header.extend([
                "UserName",
                "Verb",
                "APIPath",
                "Namespace",
                "Name",
                "APIVersion",
                "Resource",
                "SubResource",
            ]);
        }
        let mut table = Table::new(&header);
        for (name, level) in &self.shared.lock().levels {
            let running = |queue: Option<usize>| {
                let running = level.running.values();
                running.filter(move |(_, grant)| grant.queue == queue).map(
                    move |(asked, grant): &(Arc<Asked>, Grant)| {
                        let place = Place {
                            queue,
                            position: None,
                            started: Some(grant.started),
                        };
                        request(name, asked, grant.work, &place, details)
                    },
                )
            };
            for (index, queue) in level.queues.standing().enumerate() {
                for (position, (waiting, work)) in queue.waiting.iter().enumerate() {
                    let place = Place {
                        queue: Some(index),
                        position: Some(position),
                        started: None,
                    };
                    let row = request(name, &waiting.asked, *work, &place, details);
                    table.0.push(row);
                }
                table.0.extend(running(Some(index)));
            }
            table.0.extend(running(None));
        }
        table
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_is_set_in_columns_with_the_last_one_free() {
        let mut table = Table::new(&["Name", "Seats", "Last"]);
        table
            .0
            .push(vec!["workload-low".into(), "3".into(), "x".into()]);
        assert_eq!(
            table.render(),
            "Name,         Seats,  Last\nworkload-low, 3,      x\n"
        );
    }
}
