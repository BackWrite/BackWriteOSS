// SPDX-License-Identifier: Apache-2.0

//! Embeds the Windows icon and version resources into `backwrite-studio.exe`.

fn main() {
    println!("cargo:rerun-if-changed=assets/backwrite.ico");
    println!("cargo:rerun-if-env-changed=BW_EMBED_BW");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/backwrite.ico");
        res.set("ProductName", "Backwrite Studio");
        res.set("FileDescription", "Backwrite Studio");
        res.set("CompanyName", "Backwrite");
        res.set("LegalCopyright", "Apache-2.0");
        if let Err(error) = res.compile() {
            println!("cargo:warning=could not embed Windows resources: {error}");
        }
    }
}
