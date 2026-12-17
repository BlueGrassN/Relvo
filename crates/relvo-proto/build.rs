use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let proto_root = manifest_dir.join("../../proto").canonicalize()?;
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

    let fds = protox::compile(&proto_files, [&proto_root])?;
    prost_build::compile_fds(fds)?;
    Ok(())
}
