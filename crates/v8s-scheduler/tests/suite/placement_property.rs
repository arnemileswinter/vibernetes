//! Random clusters, checked against a brute-force restatement of the rules: a chosen node
//! satisfies every rule, and when no node is chosen none satisfies them all.

use serde_json::{Value, json};
use v8s_scheduler::framework::{Decision, Rng, place};
use v8s_scheduler::model::Pod;

use crate::support::{node, pod, snapshot, with_pods};

#[derive(Debug, Clone)]
struct Machine {
    name: String,
    cpu: i64,
    memory: i64,
    pods: usize,
    pool: usize,
    tainted: bool,
    cordoned: bool,
}

#[derive(Debug, Clone)]
struct Workload {
    name: String,
    cpu: i64,
    memory: i64,
    port: Option<i64>,
    pool: Option<usize>,
    tolerant: bool,
    group: usize,
    avoids: Option<usize>,
    spreads: bool,
}

impl Machine {
    fn random(rng: &mut Rng, index: usize) -> Self {
        Self {
            name: format!("node-{index:02}"),
            cpu: 1 + rng.below(8) as i64,
            memory: 1 + rng.below(8) as i64,
            pods: 1 + rng.below(6),
            pool: rng.below(3),
            tainted: rng.below(5) == 0,
            cordoned: rng.below(9) == 0,
        }
    }

    fn build(&self) -> v8s_scheduler::model::NodeInfo {
        let taints = if self.tainted {
            json!([{"key": "dedicated", "value": "x", "effect": "NoSchedule"}])
        } else {
            json!([])
        };
        node(
            &self.name,
            json!({"host": self.name, "pool": format!("pool-{}", self.pool)}),
            json!({"taints": taints, "unschedulable": self.cordoned}),
            json!({"cpu": self.cpu.to_string(), "memory": format!("{}Gi", self.memory), "pods": self.pods.to_string()}),
        )
    }
}

impl Workload {
    fn random(rng: &mut Rng, index: usize) -> Self {
        Self {
            name: format!("pod-{index:03}"),
            cpu: rng.below(4) as i64,
            memory: rng.below(4) as i64,
            port: (rng.below(4) == 0).then(|| 8000 + rng.below(2) as i64),
            pool: (rng.below(3) == 0).then(|| rng.below(3)),
            tolerant: rng.below(2) == 0,
            group: rng.below(4),
            avoids: (rng.below(4) == 0).then(|| rng.below(4)),
            spreads: rng.below(6) == 0,
        }
    }

    fn build(&self) -> Pod {
        let mut spec = json!({"containers": [{
            "name": "c",
            "resources": {"requests": {"cpu": self.cpu.to_string(), "memory": format!("{}Gi", self.memory)}},
            "ports": self.port.map_or(json!([]), |port| json!([{"hostPort": port, "containerPort": 80}])),
        }]});
        if let Some(pool) = self.pool {
            spec["nodeSelector"] = json!({"pool": format!("pool-{pool}")});
        }
        if self.tolerant {
            spec["tolerations"] = json!([{"key": "dedicated", "operator": "Exists"}]);
        }
        if let Some(group) = self.avoids {
            spec["affinity"] = json!({"podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
                {"labelSelector": {"matchLabels": {"group": format!("g{group}")}}, "topologyKey": "host"},
            ]}});
        }
        if self.spreads {
            spec["topologySpreadConstraints"] = json!([{
                "maxSkew": 1, "topologyKey": "pool", "whenUnsatisfiable": "DoNotSchedule",
                "labelSelector": {"matchLabels": {"group": format!("g{}", self.group)}},
            }]);
        }
        pod(
            &self.name,
            json!({"group": format!("g{}", self.group)}),
            spec,
        )
    }
}

// The rules, stated over the test's own description of the cluster.
fn allowed(
    workload: &Workload,
    target: usize,
    machines: &[Machine],
    placed: &[(Workload, usize)],
) -> bool {
    let machine = &machines[target];
    let here: Vec<&Workload> = placed
        .iter()
        .filter(|(_, at)| *at == target)
        .map(|(w, _)| w)
        .collect();
    let used_cpu: i64 = here.iter().map(|w| w.cpu).sum();
    let used_memory: i64 = here.iter().map(|w| w.memory).sum();
    let spread_ok = !workload.spreads || {
        // Pools the pod may go to at all, by its node selector; each counts its group mates.
        let count = |pool: usize| {
            placed
                .iter()
                .filter(|(w, at)| machines[*at].pool == pool && w.group == workload.group)
                .count()
        };
        let least = machines
            .iter()
            .filter(|m| workload.pool.is_none_or(|pool| pool == m.pool))
            .map(|m| count(m.pool))
            .min()
            .unwrap_or(0);
        count(machine.pool) <= least
    };
    !machine.cordoned
        && (!machine.tainted || workload.tolerant)
        && workload.pool.is_none_or(|pool| pool == machine.pool)
        && here.len() < machine.pods
        && (workload.cpu == 0 || used_cpu + workload.cpu <= machine.cpu)
        && (workload.memory == 0 || used_memory + workload.memory <= machine.memory)
        && workload
            .port
            .is_none_or(|port| here.iter().all(|w| w.port != Some(port)))
        && workload
            .avoids
            .is_none_or(|group| here.iter().all(|w| w.group != group))
        && here.iter().all(|w| w.avoids != Some(workload.group))
        && spread_ok
}

#[test]
fn placements_satisfy_every_rule_and_rejections_are_justified() {
    let mut placed_total = 0;
    let mut rejected_total = 0;
    for seed in 0..60 {
        let mut rng = Rng::new(seed);
        let machines: Vec<Machine> = (0..2 + rng.below(6))
            .map(|i| Machine::random(&mut rng, i))
            .collect();
        let mut placed: Vec<(Workload, usize)> = Vec::new();
        for index in 0..40 {
            let workload = Workload::random(&mut rng, index);
            let built: Vec<(Pod, usize)> = placed.iter().map(|(w, at)| (w.build(), *at)).collect();
            let cluster = snapshot(
                machines
                    .iter()
                    .enumerate()
                    .map(|(i, machine)| {
                        let pods: Vec<&Pod> = built
                            .iter()
                            .filter(|(_, at)| *at == i)
                            .map(|(p, _)| p)
                            .collect();
                        with_pods(machine.build(), &pods)
                    })
                    .collect(),
            );
            let incoming = workload.build();
            match place(&incoming, &cluster, &[], &mut rng) {
                Decision::Node(chosen) => {
                    let target = machines
                        .iter()
                        .position(|m| m.name == chosen.name())
                        .unwrap();
                    assert!(
                        allowed(&workload, target, &machines, &placed),
                        "seed {seed}: {workload:?} must not go to {:?} with {placed:?}",
                        machines[target]
                    );
                    placed.push((workload, target));
                    placed_total += 1;
                }
                Decision::Unschedulable(no_fit) => {
                    for target in 0..machines.len() {
                        assert!(
                            !allowed(&workload, target, &machines, &placed),
                            "seed {seed}: {workload:?} fits {:?} but: {}",
                            machines[target],
                            no_fit.error
                        );
                    }
                    assert_eq!(no_fit.error.rejections.len(), machines.len());
                    rejected_total += 1;
                }
            }
        }
    }
    assert!(
        placed_total > 300 && rejected_total > 300,
        "{placed_total} placed, {rejected_total} rejected"
    );
}

#[test]
fn undecodable_values_are_errors_not_panics() {
    let cases: [Value; 4] = [
        json!({"spec": {"containers": "no list"}}),
        json!({"spec": {"containers": [{"resources": {"requests": {"cpu": "lots"}}}]}}),
        json!({"spec": {"priority": "high"}}),
        json!({"spec": {"affinity": {"podAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
            {"labelSelector": {"matchExpressions": [{"key": "k", "operator": "Near"}]}, "topologyKey": "t"},
        ]}}}}),
    ];
    for case in cases {
        assert!(
            Pod::decode(&crate::support::object(&case)).is_err(),
            "{case}"
        );
    }
    // Absent and null parts are simply empty.
    let sparse = Pod::decode(&crate::support::object(&json!({
        "spec": {"containers": null, "tolerations": null, "nodeSelector": null},
        "status": null,
    })))
    .unwrap();
    assert!(sparse.tolerations.is_empty());
}
