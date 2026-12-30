use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let build_dir = manifest_dir.join("../../../build").canonicalize().unwrap_or_else(|_| {
        manifest_dir.join("../../../build")
    });
    println!("cargo:rustc-link-search=native={}", build_dir.display());
    println!("cargo:rustc-link-lib=static=ogi_verify");
    println!("cargo:rustc-link-lib=dylib=crypto");
    println!("cargo:rerun-if-changed={}/libogi_verify.a", build_dir.display());
}
