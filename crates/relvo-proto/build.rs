use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Cargo runs this program in the package directory. A shared target
    // directory may reuse the build script from a different checkout.
    // Track relative inputs so it always reads the current checkout's schema.
    let proto_root = Path::new("../../proto");
    let relvo_v1_dir = proto_root.join("relvo/v1");

    let proto_files = [
        relvo_v1_dir.join("common.proto"),
        relvo_v1_dir.join("rule.proto"),
        relvo_v1_dir.join("telemetry.proto"),
        relvo_v1_dir.join("diag.proto"),
        relvo_v1_dir.join("upgrade.proto"),
        relvo_v1_dir.join("control.proto"),
    ];

    for path in &proto_files {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    println!("cargo:rerun-if-changed={}", relvo_v1_dir.display());

    let fds = protox::compile(&proto_files, [proto_root])?;
    prost_build::compile_fds(fds)?;
    Ok(())
}
