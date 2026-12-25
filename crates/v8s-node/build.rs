//! Generates the gRPC bindings from the vendored protocol files: CRI, CSI and the kubelet's
//! plugin registration. The agent is a client of all three; servers exist for tests only.

const CRI: &str = "../../vendor/cri/v1.38.0";
const CSI: &str = "../../vendor/csi/v1.14.0";
const KUBELET: &str = "../../vendor/kubelet/v1.38.0";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-changed={CRI}/api.proto");
    println!("cargo::rerun-if-changed={CSI}/csi.proto");
    println!("cargo::rerun-if-changed={KUBELET}/pluginregistration.proto");
    tonic_prost_build::configure()
        .build_server(false)
        .build_transport(false)
        .compile_protos(&[format!("{CRI}/api.proto")], &[CRI.to_owned()])?;
    // The well-known types the CSI messages use are written by hand next to the bindings.
    tonic_prost_build::configure()
        .build_transport(false)
        .server_mod_attribute(".", "#[cfg(test)]")
        .compile_well_known_types(true)
        .compile_protos(
            &[
                format!("{CSI}/csi.proto"),
                format!("{KUBELET}/pluginregistration.proto"),
            ],
            &[CSI.to_owned(), KUBELET.to_owned()],
        )?;
    Ok(())
}
