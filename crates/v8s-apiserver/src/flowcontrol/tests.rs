use http::Method;
use serde_json::{Value, json};

use super::config::{FlowSchema, PriorityLevel};
use super::*;

const TIMEOUT: Duration = Duration::from_secs(4);
const MOMENT: Duration = Duration::from_millis(1);

fn info(method: &Method, path: &str, query: Option<&str>) -> RequestInfo {
    RequestInfo::resolve(method, path, query).unwrap()
}

fn pods() -> RequestInfo {
    info(&Method::GET, "/api/v1/namespaces/default/pods", None)
}

fn user(name: &str, groups: &[&str]) -> UserInfo {
    UserInfo {
        name: name.to_owned(),
        groups: groups.iter().map(ToString::to_string).collect(),
        ..UserInfo::default()
    }
}

/// A schema for everything the members of the group of the same name ask.
fn schema(name: &str, level: &str) -> FlowSchema {
    let stored = json!({
        "metadata": {"name": name, "uid": format!("schema-{name}")},
        "spec": {
            "priorityLevelConfiguration": {"name": level},
            "matchingPrecedence": 100,
            "distinguisherMethod": {"type": "ByUser"},
            "rules": [{
                "subjects": [{"kind": "Group", "group": {"name": name}}],
                "resourceRules": [{
                    "verbs": ["*"], "apiGroups": ["*"], "resources": ["*"],
                    "clusterScope": true, "namespaces": ["*"],
                }],
            }],
        },
    });
    FlowSchema::from_stored(stored.to_string().as_bytes()).unwrap()
}

fn level(name: &str, shares: u32, lendable: u32, response: &Value) -> PriorityLevel {
    let stored = json!({
        "metadata": {"name": name, "uid": format!("level-{name}")},
        "spec": {
            "type": "Limited",
            "limited": {
                "nominalConcurrencyShares": shares,
                "lendablePercent": lendable,
                "limitResponse": response,
            },
        },
    });
    PriorityLevel::from_stored(stored.to_string().as_bytes()).unwrap()
}

fn queue(queues: usize, length: usize) -> Value {
    json!({
        "type": "Queue",
        "queuing": {"queues": queues, "handSize": 1, "queueLengthLimit": length},
    })
}

/// Tenants on a level of their own with as many shares as the catch-all, so that each
/// of the two has half the seats of the server.
fn tenants(response: &Value) -> Configuration {
    Configuration::digest(
        1,
        vec![schema("tenants", "small")],
        vec![level("small", 5, 0, response)],
    )
}

fn limit_of(flow: &FlowControl, level: &str) -> usize {
    flow.shared.lock().levels[level].queues.limit()
}

#[tokio::test]
async fn nodes_electors_and_administrators_are_vital() {
    let store = v8s_store::Store::open(
        Box::new(v8s_store::Memory::new()),
        crate::registry::Registry::store_config(v8s_store::Config::default()),
    )
    .unwrap();
    let registry = crate::registry::Registry::new(store);
    registry.bootstrap().await.unwrap();
    let configuration = registry.flow_configuration();
    let lease = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/n1";
    let status = "/api/v1/namespaces/default/pods/p/status";
    let review = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews";
    let account = "system:serviceaccounts";
    for (name, group, method, path, vital) in [
        ("system:node:n1", "system:nodes", Method::PUT, lease, true),
        ("system:node:n1", "system:nodes", Method::PUT, status, true),
        ("system:kube-scheduler", "a", Method::PUT, lease, true),
        ("admin", "system:masters", Method::PUT, status, true),
        ("jane", "devs", Method::PUT, lease, false),
        (
            "system:serviceaccount:a:b",
            account,
            Method::POST,
            review,
            false,
        ),
    ] {
        let user = user(name, &[group, "system:authenticated"]);
        // Without a bound on what runs too.
        for seats in [0, 100] {
            let (classification, seat) = FlowControl::new(seats, TIMEOUT)
                .admit(&configuration, &info(&method, path, None), &user, || {
                    Work::ONE
                })
                .await;
            assert!(seat.is_ok());
            assert_eq!(classification.is_vital(), vital, "{name} {path}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_request_is_named_by_schema_and_level_and_holds_a_seat_while_it_runs() {
    let flow = FlowControl::new(2, TIMEOUT);
    let configuration = tenants(&queue(2, 1));
    let jane = user("jane", &["tenants", "system:authenticated"]);
    let (classification, seat) = flow
        .admit(&configuration, &pods(), &jane, || Work::ONE)
        .await;
    let seat = seat.unwrap();
    let mut headers = HeaderMap::new();
    classification.stamp(&mut headers);
    assert_eq!(headers["x-kubernetes-pf-flowschema-uid"], "schema-tenants");
    assert_eq!(headers["x-kubernetes-pf-prioritylevel-uid"], "level-small");
    assert_eq!(flow.shared.lock().levels["small"].queues.executing(), 1);
    drop(seat);
    assert_eq!(flow.shared.lock().levels["small"].queues.executing(), 0);

    // The mandatory objects that are not stored have no uid to name.
    let joe = user("joe", &["system:authenticated"]);
    let (classification, seat) = flow
        .admit(&configuration, &pods(), &joe, || Work::ONE)
        .await;
    assert!(seat.is_ok());
    let mut headers = HeaderMap::new();
    classification.stamp(&mut headers);
    assert!(headers.is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_seats_of_the_server_are_divided_by_shares() {
    let flow = FlowControl::new(20, TIMEOUT);
    let configuration = Configuration::digest(
        1,
        vec![schema("tenants", "large")],
        vec![level("large", 15, 0, &json!({"type": "Reject"}))],
    );
    let jane = user("jane", &["tenants"]);
    let mut seats = Vec::new();
    for _ in 0..15 {
        seats.push(
            flow.admit(&configuration, &pods(), &jane, || Work::ONE)
                .await
                .1
                .unwrap(),
        );
    }
    assert_eq!(limit_of(&flow, "large"), 15);
    assert_eq!(limit_of(&flow, "catch-all"), 5);
    let (_, refused) = flow
        .admit(&configuration, &pods(), &jane, || Work::ONE)
        .await;
    let refused = refused.unwrap_err();
    assert_eq!(refused.code, 429);
    assert_eq!(refused.retry_after_seconds(), Some(1));

    // The full level does not hold up the others, and the exempt has no limit at all.
    let joe = user("joe", &["system:authenticated"]);
    assert!(
        flow.admit(&configuration, &pods(), &joe, || Work::ONE)
            .await
            .1
            .is_ok()
    );
    let admin = user("admin", &["system:masters"]);
    for _ in 0..30 {
        seats.push(
            flow.admit(&configuration, &pods(), &admin, || Work::ONE)
                .await
                .1
                .unwrap(),
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_request_without_a_seat_waits_in_its_queue_until_one_is_free() {
    let flow = FlowControl::new(2, TIMEOUT);
    let configuration = tenants(&queue(2, 1));
    let jane = user("jane", &["tenants"]);
    let request = pods();
    let first = flow
        .admit(&configuration, &request, &jane, || Work::ONE)
        .await
        .1
        .unwrap();
    let mut second = Box::pin(flow.admit(&configuration, &request, &jane, || Work::ONE));
    assert!(timeout(MOMENT, &mut second).await.is_err(), "it waits");
    assert_eq!(flow.shared.lock().levels["small"].queues.waiting(), 1);

    // The queue of the flow holds one; the next is refused at once.
    let (_, third) = flow
        .admit(&configuration, &request, &jane, || Work::ONE)
        .await;
    assert_eq!(third.unwrap_err().code, 429);

    drop(first);
    let (_, second) = timeout(MOMENT, second).await.unwrap();
    assert!(second.is_ok());
}

#[tokio::test(start_paused = true)]
async fn waiting_ends_after_a_quarter_of_the_request_timeout() {
    let flow = FlowControl::new(2, TIMEOUT);
    let configuration = tenants(&queue(2, 1));
    let jane = user("jane", &["tenants"]);
    let request = pods();
    let first = flow
        .admit(&configuration, &request, &jane, || Work::ONE)
        .await
        .1
        .unwrap();
    let asked = Instant::now();
    let (_, second) = flow
        .admit(&configuration, &request, &jane, || Work::ONE)
        .await;
    assert_eq!(second.unwrap_err().code, 429);
    assert_eq!(asked.elapsed(), TIMEOUT / 4);
    assert_eq!(flow.shared.lock().levels["small"].queues.waiting(), 0);
    drop(first);
    assert!(
        flow.admit(&configuration, &request, &jane, || Work::ONE)
            .await
            .1
            .is_ok()
    );
}

#[tokio::test(start_paused = true)]
async fn a_request_that_goes_away_gives_up_its_place_and_its_seat() {
    let flow = FlowControl::new(2, TIMEOUT);
    let configuration = tenants(&queue(2, 2));
    let jane = user("jane", &["tenants"]);
    let request = pods();
    let first = flow
        .admit(&configuration, &request, &jane, || Work::ONE)
        .await
        .1
        .unwrap();

    let mut leaving = Box::pin(flow.admit(&configuration, &request, &jane, || Work::ONE));
    assert!(timeout(MOMENT, &mut leaving).await.is_err());
    drop(leaving);
    assert_eq!(flow.shared.lock().levels["small"].queues.waiting(), 0);

    // One that was given the seat but never came to take it passes it on.
    let mut absent = Box::pin(flow.admit(&configuration, &request, &jane, || Work::ONE));
    assert!(timeout(MOMENT, &mut absent).await.is_err());
    let mut patient = Box::pin(flow.admit(&configuration, &request, &jane, || Work::ONE));
    assert!(timeout(MOMENT, &mut patient).await.is_err());
    drop(first);
    drop(absent);
    let (_, seat) = timeout(MOMENT, patient).await.unwrap();
    assert!(seat.is_ok());
    assert_eq!(flow.shared.lock().levels["small"].queues.executing(), 1);
}

#[tokio::test(start_paused = true)]
async fn what_stays_open_takes_no_seat_but_a_watch_does_while_it_starts() {
    let flow = FlowControl::new(2, TIMEOUT);
    let configuration = Configuration::default();
    let jane = user("jane", &["system:authenticated"]);
    let mut seats = Vec::new();
    for _ in 0..2 {
        seats.push(
            flow.admit(&configuration, &pods(), &jane, || Work::ONE)
                .await
                .1
                .unwrap(),
        );
    }
    assert!(
        flow.admit(&configuration, &pods(), &jane, || Work::ONE)
            .await
            .1
            .is_err()
    );
    let exec = info(
        &Method::POST,
        "/api/v1/namespaces/default/pods/web/exec",
        None,
    );
    let (classification, seat) = flow.admit(&configuration, &exec, &jane, || Work::ONE).await;
    assert!(seat.is_ok());
    let mut headers = HeaderMap::new();
    classification.stamp(&mut headers);
    assert!(headers.is_empty());
    let watch = info(
        &Method::GET,
        "/api/v1/namespaces/default/pods",
        Some("watch=true"),
    );
    assert!(
        flow.admit(&configuration, &watch, &jane, || Work::ONE)
            .await
            .1
            .is_err()
    );
}

#[tokio::test(start_paused = true)]
async fn without_a_server_limit_nothing_is_held_back() {
    let flow = FlowControl::new(0, TIMEOUT);
    let configuration = Configuration::default();
    let jane = user("jane", &["system:authenticated"]);
    let mut seats = Vec::new();
    for _ in 0..50 {
        seats.push(
            flow.admit(&configuration, &pods(), &jane, || Work::ONE)
                .await
                .1
                .unwrap(),
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_idle_level_lends_its_seats_and_gets_them_back_when_it_asks() {
    let flow = FlowControl::new(25, TIMEOUT * 100);
    let configuration = Configuration::digest(
        1,
        vec![schema("lenders", "lender"), schema("borrowers", "borrower")],
        vec![
            level("lender", 15, 100, &queue(1, 50)),
            level("borrower", 5, 0, &json!({"type": "Reject"})),
        ],
    );
    let lender = user("l", &["lenders"]);
    let borrower = user("b", &["borrowers"]);
    let request = pods();
    let held = flow
        .admit(&configuration, &request, &borrower, || Work::ONE)
        .await
        .1;
    assert!(held.is_ok());
    assert_eq!(limit_of(&flow, "lender"), 0);
    assert_eq!(limit_of(&flow, "borrower"), 12);

    // The level that lent everything still runs one request; three more wait.
    let running = flow
        .admit(&configuration, &request, &lender, || Work::ONE)
        .await
        .1;
    assert!(running.is_ok());
    let mut waiting = Vec::new();
    for _ in 0..3 {
        let mut asked = Box::pin(flow.admit(&configuration, &request, &lender, || Work::ONE));
        assert!(timeout(MOMENT, &mut asked).await.is_err());
        waiting.push(asked);
    }

    // The next division sees the demand and gives the seats back.
    tokio::time::advance(ADJUSTMENT_PERIOD).await;
    drop(held);
    assert_eq!(limit_of(&flow, "lender"), 7);
    assert_eq!(limit_of(&flow, "borrower"), 9);
    for asked in waiting {
        assert!(timeout(MOMENT, asked).await.unwrap().1.is_ok());
    }
}

#[tokio::test(start_paused = true)]
async fn the_levels_follow_the_newest_configuration() {
    let flow = FlowControl::new(2, TIMEOUT);
    let queuing = tenants(&queue(2, 1));
    let jane = user("jane", &["tenants"]);
    let request = pods();
    let first = flow
        .admit(&queuing, &request, &jane, || Work::ONE)
        .await
        .1
        .unwrap();
    let mut second = Box::pin(flow.admit(&queuing, &request, &jane, || Work::ONE));
    assert!(timeout(MOMENT, &mut second).await.is_err());

    // The level is gone from the objects: who is there is served, then it is forgotten.
    let without = Configuration::digest(2, Vec::new(), Vec::new());
    let (_, seat) = flow.admit(&without, &request, &jane, || Work::ONE).await;
    assert!(seat.is_ok(), "jane now falls under the catch-all");
    assert!(flow.shared.lock().levels.contains_key("small"));
    // A request that still carries the older objects does not bring them back.
    drop(flow.admit(&queuing, &request, &jane, || Work::ONE).await);
    assert_eq!(flow.shared.lock().version, Some(2));
    drop(first);
    drop(timeout(MOMENT, second).await.unwrap());
    assert!(!flow.shared.lock().levels.contains_key("small"));
}

fn wide(initial: usize) -> Work {
    Work {
        initial,
        ..Work::ONE
    }
}

#[tokio::test(start_paused = true)]
async fn a_request_takes_the_seats_of_its_work() {
    let flow = FlowControl::new(20, TIMEOUT);
    let configuration = tenants(&json!({"type": "Reject"}));
    let jane = user("jane", &["tenants"]);
    let executing = || flow.shared.lock().levels["small"].queues.executing();
    let first = flow.admit(&configuration, &pods(), &jane, || wide(4)).await;
    let _second = flow.admit(&configuration, &pods(), &jane, || wide(4)).await;
    assert_eq!(executing(), 8);
    let (_, third) = flow.admit(&configuration, &pods(), &jane, || wide(4)).await;
    assert_eq!(third.unwrap_err().code, 429);
    drop(first);
    assert_eq!(executing(), 4);
    assert!(
        flow.admit(&configuration, &pods(), &jane, || wide(4))
            .await
            .1
            .is_ok()
    );
}

#[tokio::test(start_paused = true)]
async fn a_request_is_no_wider_than_its_level_lets_one_be() {
    let flow = FlowControl::new(20, TIMEOUT);
    // Ten seats, and flows dealt one queue each: a request takes two of them at most.
    let configuration = tenants(&queue(2, 1));
    let jane = user("jane", &["tenants"]);
    let _seat = flow.admit(&configuration, &pods(), &jane, || wide(8)).await;
    assert_eq!(flow.shared.lock().levels["small"].queues.executing(), 2);
}

#[tokio::test(start_paused = true)]
async fn seats_for_the_watches_a_write_wakes_are_held_after_it_ended() {
    let flow = FlowControl::new(20, TIMEOUT);
    let configuration = tenants(&json!({"type": "Reject"}));
    let jane = user("jane", &["tenants"]);
    let work = Work {
        initial: 1,
        after: 3,
        linger: Duration::from_millis(10),
    };
    let executing = || flow.shared.lock().levels["small"].queues.executing();
    let seat = flow.admit(&configuration, &pods(), &jane, || work).await.1;
    assert_eq!(executing(), 3);
    drop(seat);
    assert_eq!(executing(), 3);
    tokio::time::sleep(Duration::from_millis(9)).await;
    assert_eq!(executing(), 3);
    tokio::time::sleep(Duration::from_millis(2)).await;
    assert_eq!(executing(), 0);
}

#[tokio::test(start_paused = true)]
async fn what_runs_and_what_waits_can_be_looked_at() {
    const PAGES: &str = "/debug/api_priority_and_fairness/";
    let flow = FlowControl::new(2, TIMEOUT);
    let configuration = tenants(&queue(1, 1));
    let jane = user("jane", &["tenants", "system:authenticated"]);
    let list = pods();
    let admit = || flow.admit(&configuration, &list, &jane, || Work::ONE);
    let dump = |page: &str| flow.dump(&format!("{PAGES}{page}"), true).unwrap();
    let row = |page: &str| -> Vec<String> {
        let table = dump(page);
        let row = table.lines().find(|line| line.starts_with("small,"));
        let cells = row.unwrap().split(',');
        cells.map(|cell| cell.trim().to_owned()).collect()
    };

    let seat = admit().await.1.unwrap();
    let mut waits = Box::pin(admit());
    assert!(timeout(MOMENT, &mut waits).await.is_err());
    assert!(admit().await.1.is_err());

    let level = ["small", "1", "false", "false", "1", "1", "1", "1", "0", "0"];
    assert_eq!(row("dump_priority_levels"), level);
    assert_eq!(row("dump_queues")[..5], ["small", "0", "1", "1", "1"]);
    let requests = dump("dump_requests");
    let mine: Vec<Vec<&str>> = requests
        .lines()
        .filter(|line| line.starts_with("small,"))
        .map(|line| line.split(',').map(str::trim).collect())
        .collect();
    assert_eq!(mine.len(), 2, "{requests}");
    assert_eq!(mine[0][..5], ["small", "tenants", "0", "0", "jane"]);
    assert_eq!(mine[0][9], "0001-01-01T00:00:00Z");
    assert_eq!(mine[1][2..4], ["0", "-1"]);
    let path = "/api/v1/namespaces/default/pods";
    let asked = ["jane", "list", path, "default", "", "v1", "pods", ""];
    assert_eq!(mine[1][10..], asked);

    drop(waits);
    drop(seat);
    let level = ["small", "0", "true", "false", "0", "0", "1", "2", "0", "1"];
    assert_eq!(row("dump_priority_levels"), level);
    let plain = flow.dump(&format!("{PAGES}dump_requests"), false).unwrap();
    assert!(!plain.contains("UserName"));
    assert!(flow.dump(&format!("{PAGES}other"), false).is_none());
}
