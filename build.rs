fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Use a vendored protoc so the build does not depend on a system install.
    std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);
    println!("cargo:rerun-if-changed=proto/blindmatch/v1/psi.proto");
    tonic_prost_build::configure()
        .compile_protos(&["proto/blindmatch/v1/psi.proto"], &["proto"])?;
    Ok(())
}
