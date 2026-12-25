//! Times the protobuf transcoder on a typical Pod:
//! `cargo run --release -p v8s-api --example proto_pod`.

use std::error::Error;
use std::hint::black_box;
use std::time::Instant;

use serde_json::Value;
use v8s_api::proto;
use v8s_api::schema::Tables;

const POD: &str = include_str!("../tests/proto/pod-typical.json");
const ROUNDS: u32 = 20_000;

fn time(what: &str, mut run: impl FnMut()) {
    let start = Instant::now();
    for _ in 0..ROUNDS {
        run();
    }
    println!(
        "{what}: {} ns/op",
        start.elapsed().as_nanos() / u128::from(ROUNDS)
    );
}

fn main() -> Result<(), Box<dyn Error>> {
    let pod: Value = serde_json::from_str(POD)?;
    let schema = Tables::builtin().kind("", "v1", "Pod").ok_or("no Pod")?;
    let body = proto::encode(&pod, schema)?.bytes;
    println!("JSON {} bytes, protobuf {} bytes", POD.len(), body.len());

    time("JSON to value", || {
        black_box(serde_json::from_str::<Value>(black_box(POD)).is_ok());
    });
    time("value to protobuf", || {
        black_box(proto::encode(black_box(&pod), schema).is_ok());
    });
    time("protobuf to value", || {
        black_box(proto::decode(black_box(&body), Tables::builtin()).is_ok());
    });
    Ok(())
}
