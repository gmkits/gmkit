fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        // A packaged C client must not record the build machine's Cargo target path.
        println!("cargo::rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libgmkit_ffi.dylib");
    }
}
