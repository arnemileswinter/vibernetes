//! Generates the CRI client bindings from the vendored `api.proto`.

const PROTO_DIR: &str = "../../vendor/cri/v1.38.0";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-changed={PROTO_DIR}/api.proto");
    tonic_prost_build::configure()
        .build_server(false)
        .build_transport(false)
        .compile_protos(&[format!("{PROTO_DIR}/api.proto")], &[PROTO_DIR.to_owned()])?;
    Ok(())
}
