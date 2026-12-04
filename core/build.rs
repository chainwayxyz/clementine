use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

use vergen_git2::{Cargo, Emitter, Git2, Rustc};

fn trim_ascii_end(s: &str) -> &str {
    let trimmed_len = s
        .as_bytes()
        .iter()
        .rposition(|&b| !b.is_ascii_whitespace())
        .map_or(0, |pos| pos + 1);
    &s[..trimmed_len]
}

fn compile_protobuf() {
    // Try to set PROTOC env var if on *nix.
    if let Ok(output) = Command::new("which").args(["protoc"]).output() {
        // Skip compilation, if command failed.
        if !output.status.success() {
            return;
        }

        // Set env var.
        let path = String::from_utf8_lossy(&output.stdout);
        env::set_var("PROTOC", trim_ascii_end(&path));
    }

    // Skip compilation if env var is not set.
    if env::var("PROTOC").is_err() {
        return;
    };

    let proto_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/proto/");
    let protos = &["clementine.proto"];

    let proto_files: Vec<String> = protos
        .iter()
        .map(|proto| {
            proto_root
                .join(proto)
                .to_str()
                .expect("proto_root is not a valid path")
                .to_owned()
        })
        .collect();

    // Tell Cargo that if a proto file changes, rerun this build script.
    for pf in &proto_files {
        println!("cargo:rerun-if-changed={pf}");
    }

    // Compile server and client code from proto files
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .out_dir("./src/proto")
        .compile_protos(
            &proto_files,
            &[proto_root
                .to_str()
                .expect("proto_root is not a valid path")
                .to_owned()],
        )
        .expect("Failed to compile protos");
}

fn main() {
    compile_protobuf();
    let cargo = Cargo::all_cargo();
    // Release builds must be reproducible: emit only values fixed by the commit, not
    // build time, host info, or clone-dependent git data (branch, count, describe, dirty).
    let git2 = Git2::builder()
        .local_repo_path(PathBuf::from("..")) // .git folder is in the workspace folder
        .sha(false)
        .commit_date(true)
        .commit_timestamp(true)
        .commit_author_name(true)
        .commit_author_email(true)
        .commit_message(true)
        .build();
    let rustc = Rustc::all_rustc();

    Emitter::default()
        .add_instructions(&cargo)
        .expect("Failed to add cargo instructions")
        .add_instructions(&git2)
        .expect("Failed to add git instructions")
        .add_instructions(&rustc)
        .expect("Failed to add rustc instructions")
        .emit()
        .expect("Failed to emit vergen");
}
