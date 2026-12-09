#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

// The Android cdylib is not a Rust-linkable rlib. Share its crate root for host runs.
include!("lib.rs");

fn main() {
    run();
}
