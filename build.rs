fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Use a vendored protoc so the build needs no system-wide install.
    if std::env::var_os("PROTOC").is_none() {
        std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);
    }
    tonic_build::compile_protos("proto/backdoor.proto")?;
    Ok(())
}
