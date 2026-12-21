use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=bpf/monitor.bpf.c");
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let object = out.join("monitor.bpf.o");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "linux" {
        std::fs::write(&object, []).expect("write stub object");
        return;
    }
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let define = match arch.as_str() {
        "x86_64" => "__TARGET_ARCH_x86",
        "aarch64" => "__TARGET_ARCH_arm64",
        other => panic!("unsupported Linux architecture for eBPF build: {other}"),
    };
    let status = Command::new("clang")
        .args([
            "-O2",
            "-g",
            "-target",
            "bpf",
            "-D",
            define,
            "-Wall",
            "-Werror",
            "-c",
            "bpf/monitor.bpf.c",
            "-o",
        ])
        .arg(&object)
        .status();
    match status {
        Ok(s) if s.success() => {}
        Ok(s) => panic!("clang failed to build bpf/monitor.bpf.c: {s}"),
        Err(e) => panic!(
            "clang is required to build the Linux eBPF collector ({e}). Install clang and retry."
        ),
    }
}
