/// Build script for market-data-feed.
/// Links against DPDK libraries and generates Rust FFI bindings
/// for the DPDK rte_mbuf, rte_ethdev, and rte_mempool APIs.
use std::env;
use std::path::PathBuf;

fn main() {
    // Tell cargo to re-run if DPDK headers change
    println!("cargo:rerun-if-changed=wrapper.h");
    println!("cargo:rerun-if-changed=build.rs");

    // Locate DPDK via pkg-config
    let dpdk_libs = match pkg_config::Config::new()
        .atleast_version("21.11")
        .probe("libdpdk")
    {
        Ok(lib) => {
            for path in &lib.include_paths {
                println!(
                    "cargo:include={}",
                    path.to_str().expect("non-utf8 include path")
                );
            }
            lib.libs
        }
        Err(e) => {
            // Fallback: user has set DPDK_HOME or it's in standard locations
            println!("cargo:warning=pkg-config failed for libdpdk: {e}");
            println!("cargo:warning=falling back to DPDK_HOME env var or default paths");
            let dpdk_home = env::var("DPDK_HOME").unwrap_or_else(|_| "/usr/local".into());
            let include_dir = PathBuf::from(&dpdk_home).join("include");
            let lib_dir = PathBuf::from(&dpdk_home).join("lib");
            println!(
                "cargo:include={}",
                include_dir.to_str().expect("non-utf8 path")
            );
            println!("cargo:rustc-link-search={}", lib_dir.display());
            vec!["rte_mbuf".into(), "rte_ethdev".into(), "rte_mempool".into()]
        }
    };

    // Link DPDK libraries
    for lib in &dpdk_libs {
        println!("cargo:rustc-link-lib=static={}", lib);
    }
    // Also link system dependencies DPDK requires
    println!("cargo:rustc-link-lib=dylib=numa");
    println!("cargo:rustc-link-lib=dylib=pcap");

    // Generate FFI bindings for DPDK structures we need
    let bindings = bindgen::Builder::default()
        .header("wrapper.h")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .allowlist_function("rte_pktmbuf_.*")
        .allowlist_function("rte_eth_.*")
        .allowlist_function("rte_mempool_.*")
        .allowlist_function("rte_mbuf_.*")
        .allowlist_function("rte_ipv4_.*")
        .allowlist_function("rte_udp_.*")
        .allowlist_type("rte_mbuf")
        .allowlist_type("rte_ether_addr")
        .allowlist_type("rte_ipv4_hdr")
        .allowlist_type("rte_udp_hdr")
        .allowlist_type("rte_mempool")
        .allowlist_type("rte_eth_.*")
        .allowlist_var("RTE_MBUF_.*")
        .allowlist_var("RTE_ETHER_.*")
        .size_t_is_usize(true)
        .generate()
        .expect("Unable to generate DPDK bindings");

    let out_path = PathBuf::from(env::var("OUT_DIR").unwrap());
    bindings
        .write_to_file(out_path.join("dpdk_bindings.rs"))
        .expect("Could not write DPDK bindings");
}
