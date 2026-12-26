//! Gives memory that is free inside the heaps of glibc back to the kernel. By itself glibc
//! returns only the end of a heap: one small allocation that outlives a large piece of work
//! keeps all that was freed before it.
//!
//! Other allocators are left alone.

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod glibc;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod idle;

/// Looks every few seconds, for as long as the process runs, whether the heaps hold much
/// memory that nothing uses, and gives it back if they do.
///
/// # Errors
/// No thread could be started.
pub fn keep_small() -> std::io::Result<()> {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    std::thread::Builder::new()
        .name("heap".to_owned())
        .stack_size(STACK)
        .spawn(idle::keep_small)?;
    Ok(())
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
const STACK: usize = 64 * 1024;

/// Gives back every page of the heaps that nothing uses.
pub fn give_back() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    glibc::trim();
}
