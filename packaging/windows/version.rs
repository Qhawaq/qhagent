//! Build script shared by every program: version information for Windows (Properties > Details).
//! Product name and version are the same in all of them; code signing checks both.

fn main() {
    println!("cargo:rerun-if-changed={}", file!());
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let exe = format!("{}.exe", env!("CARGO_PKG_NAME"));
    let mut r = winresource::WindowsResource::new();
    r.set("ProductName", "qhagent")
        .set("CompanyName", "Mariano Mancini (Qhawaq)")
        .set("FileDescription", env!("CARGO_PKG_DESCRIPTION"))
        .set("InternalName", env!("CARGO_PKG_NAME"))
        .set("OriginalFilename", &exe)
        .set("LegalCopyright", "Mariano Mancini (Qhawaq) and contributors. Apache License 2.0");
    r.compile().expect("version information");
}
