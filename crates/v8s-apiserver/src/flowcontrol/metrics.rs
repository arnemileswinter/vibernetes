//! What the dispatcher counts, under the names upstream dashboards read.

use v8s_metrics::{CounterVec, GaugeVec, Group, HistogramVec};

const LEVELS: usize = 64;
const FLOWS: usize = 512;

pub(super) static REJECTED: CounterVec<3> = CounterVec::new(
    "apiserver_flowcontrol_rejected_requests_total",
    "Number of requests rejected by API Priority and Fairness subsystem",
    ["priority_level", "flow_schema", "reason"],
    FLOWS * 4,
    (),
);
pub(super) static DISPATCHED: CounterVec<2> = CounterVec::new(
    "apiserver_flowcontrol_dispatched_requests_total",
    "Number of requests executed by API Priority and Fairness subsystem",
    ["priority_level", "flow_schema"],
    FLOWS,
    (),
);
pub(super) static IN_QUEUE: GaugeVec<2> = GaugeVec::new(
    "apiserver_flowcontrol_current_inqueue_requests",
    "Number of requests currently pending in queues of the API Priority and Fairness subsystem",
    ["priority_level", "flow_schema"],
    FLOWS,
    (),
);
pub(super) static EXECUTING: GaugeVec<2> = GaugeVec::new(
    "apiserver_flowcontrol_current_executing_requests",
    "Number of requests in initial (for a WATCH) or any (for a non-WATCH) execution stage in the API Priority and Fairness subsystem",
    ["priority_level", "flow_schema"],
    FLOWS,
    (),
);
pub(super) static EXECUTING_SEATS: GaugeVec<1> = GaugeVec::new(
    "apiserver_flowcontrol_current_executing_seats",
    "Concurrency (number of seats) occupied by the currently executing (initial stage for a WATCH, any stage otherwise) requests in the API Priority and Fairness subsystem",
    ["priority_level"],
    LEVELS,
    (),
);
pub(super) static WAIT_DURATION: HistogramVec<3> = HistogramVec::new(
    "apiserver_flowcontrol_request_wait_duration_seconds",
    "Length of time a request spent waiting in its queue",
    ["priority_level", "flow_schema", "execute"],
    FLOWS * 2,
    &[
        0.0, 0.005, 0.02, 0.05, 0.1, 0.2, 0.5, 1.0, 2.0, 5.0, 10.0, 15.0, 30.0,
    ],
);
pub(super) static EXECUTION_DURATION: HistogramVec<3> = HistogramVec::new(
    "apiserver_flowcontrol_request_execution_seconds",
    "Duration of initial stage (for a WATCH) or any (for a non-WATCH) stage of request execution in the API Priority and Fairness subsystem",
    ["priority_level", "flow_schema", "type"],
    FLOWS * 2,
    &[
        0.0, 0.005, 0.02, 0.05, 0.1, 0.2, 0.5, 1.0, 2.0, 5.0, 10.0, 15.0, 30.0,
    ],
);
pub(super) static QUEUE_LENGTH_AFTER_ENQUEUE: HistogramVec<2> = HistogramVec::new(
    "apiserver_flowcontrol_request_queue_length_after_enqueue",
    "Length of queue in the API Priority and Fairness subsystem, as seen by each request after it is enqueued",
    ["priority_level", "flow_schema"],
    FLOWS,
    &[0.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0],
);
pub(super) static WORK_ESTIMATED_SEATS: HistogramVec<2> = HistogramVec::new(
    "apiserver_flowcontrol_work_estimated_seats",
    "Number of estimated seats (maximum of initial and final seats) associated with requests in API Priority and Fairness",
    ["priority_level", "flow_schema"],
    FLOWS,
    &[1.0, 2.0, 4.0, 10.0],
);
pub(super) static NOMINAL_LIMIT: GaugeVec<1> = GaugeVec::new(
    "apiserver_flowcontrol_nominal_limit_seats",
    "Nominal number of execution seats configured for each priority level",
    ["priority_level"],
    LEVELS,
    (),
);
pub(super) static LOWER_LIMIT: GaugeVec<1> = GaugeVec::new(
    "apiserver_flowcontrol_lower_limit_seats",
    "Configured lower bound on number of execution seats available to each priority level",
    ["priority_level"],
    LEVELS,
    (),
);
pub(super) static UPPER_LIMIT: GaugeVec<1> = GaugeVec::new(
    "apiserver_flowcontrol_upper_limit_seats",
    "Configured upper bound on number of execution seats available to each priority level",
    ["priority_level"],
    LEVELS,
    (),
);
pub(super) static CURRENT_LIMIT: GaugeVec<1> = GaugeVec::new(
    "apiserver_flowcontrol_current_limit_seats",
    "current derived number of execution seats available to each priority level",
    ["priority_level"],
    LEVELS,
    (),
);
pub(super) static DEMAND_HIGH_WATERMARK: GaugeVec<1> = GaugeVec::new(
    "apiserver_flowcontrol_demand_seats_high_watermark",
    "High watermark, over last adjustment period, of demand_seats",
    ["priority_level"],
    LEVELS,
    (),
);
pub(super) static DEMAND_SMOOTHED: GaugeVec<1> = GaugeVec::new(
    "apiserver_flowcontrol_demand_seats_smoothed",
    "Smoothed seat demands",
    ["priority_level"],
    LEVELS,
    (),
);
pub(super) static FAIR_FRACTION: GaugeVec<0> = GaugeVec::new(
    "apiserver_flowcontrol_seat_fair_frac",
    "Fair fraction of server's concurrency to allocate to each priority level that can use it",
    [],
    1,
    (),
);

/// What a metrics endpoint exposes of the dispatcher.
pub static METRICS: Group = Group(&[
    &REJECTED,
    &DISPATCHED,
    &IN_QUEUE,
    &EXECUTING,
    &EXECUTING_SEATS,
    &WAIT_DURATION,
    &EXECUTION_DURATION,
    &QUEUE_LENGTH_AFTER_ENQUEUE,
    &WORK_ESTIMATED_SEATS,
    &NOMINAL_LIMIT,
    &LOWER_LIMIT,
    &UPPER_LIMIT,
    &CURRENT_LIMIT,
    &DEMAND_HIGH_WATERMARK,
    &DEMAND_SMOOTHED,
    &FAIR_FRACTION,
]);
