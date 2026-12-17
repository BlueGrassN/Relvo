#![forbid(unsafe_code)]

fn main() {
    // rust-embed tracks existing files. Watch the tree too so a newly added
    // asset is embedded even when no previously known file changes.
    if cfg!(feature = "embed-web") {
        println!("cargo:rerun-if-changed=../../web/dist");
    }
}
