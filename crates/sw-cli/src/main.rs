//! Placeholder for the admin CLI. It exists so the workspace builds, lints and measures a real binary
//! in step 1.0. The first real command arrives in step 1.5.

fn main() {
    println!("sw {}", env!("CARGO_PKG_VERSION"));
}
