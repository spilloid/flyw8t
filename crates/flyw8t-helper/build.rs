//! Use the agent's hybrid CRT policy: static VC runtime, Windows system UCRT.
//! The downloaded helper must start without the Visual C++ redistributable and
//! must not load a DLL planted beside its executable.

fn main() {
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        for arg in [
            "/NODEFAULTLIB:vcruntime.lib",
            "/DEFAULTLIB:libvcruntime.lib",
            // LOAD_LIBRARY_SEARCH_SYSTEM32 for the remaining imported DLLs.
            "/DEPENDENTLOADFLAG:0x800",
        ] {
            println!("cargo:rustc-link-arg-bins={arg}");
        }
    }
}
