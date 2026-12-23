#![forbid(unsafe_code)]

#[cfg(test)]
mod router_tests;
#[cfg(test)]
use relvo_panel::serve::serve_bounded;
#[cfg(test)]
use relvo_panel::{acme, assemble, assets, pkg_cache, router, server};

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> anyhow::Result<()> {
    relvo_panel::entry::run(std::env::args_os().collect())
}
