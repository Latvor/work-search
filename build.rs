// Deterministic linking. The MSVC linker otherwise stamps every link with the current
// time and a fresh debug-information GUID, so rebuilding identical sources yields a
// different executable and a rebuilt release cannot be matched to the one qualified.
// /Brepro derives both values from the linked output instead. This lives in the build
// script so it applies however Cargo is invoked, including from outside the checkout.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg=/Brepro");
    }
}
