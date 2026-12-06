//! Compiles the pinned OpenShell credential-driver protocol into Rust.
//!
//! The vendored `protoc` keeps the build hermetic: neither `protoc` nor
//! `protoc-gen-prost` needs to be installed on the build host.

use std::{env, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let proto_root = manifest_dir.join("proto");

    let mut config = tonic_prost_build::Config::new();
    let include = match env::var_os("PROTOC") {
        // A caller-supplied protoc resolves its own well-known includes.
        None => {
            config.protoc_executable(protoc_bin_vendored::protoc_bin_path()?);
            Some(protoc_bin_vendored::include_path()?)
        }
        Some(_) => None,
    };

    let mut include_dirs = vec![proto_root.clone()];
    include_dirs.extend(include);

    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_with_config(
            config,
            &[
                proto_root.join("credential_driver.proto"),
                proto_root.join("datamodel.proto"),
                proto_root.join("extension.proto"),
            ],
            &include_dirs,
        )?;

    Ok(())
}
