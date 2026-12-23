fn main() {
    println!("cargo:rerun-if-changed=assets/cryptarch.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/cryptarch.ico");
        if let Err(e) = res.compile() {
            println!("cargo:warning=building without an exe icon: {e}");
        }
    }
}
