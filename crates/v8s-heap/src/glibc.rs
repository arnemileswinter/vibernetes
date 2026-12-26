//! The two calls into glibc.
#![expect(
    unsafe_code,
    reason = "no crate of the tree wraps them; each block says why it is sound"
)]

use std::ffi::c_int;

/// `struct mallinfo2` of `malloc.h`.
#[repr(C)]
struct Mallinfo2 {
    arena: usize,
    ordblks: usize,
    smblks: usize,
    hblks: usize,
    hblkhd: usize,
    usmblks: usize,
    fsmblks: usize,
    uordblks: usize,
    fordblks: usize,
    keepcost: usize,
}

// SAFETY: these are the declarations of `malloc.h`. Both functions may be called by any
// thread at any time, take no pointer and give none: `mallinfo2` only counts, and
// `malloc_trim` drops only pages that lie in free chunks, whose content nobody may read.
unsafe extern "C" {
    safe fn malloc_trim(pad: usize) -> c_int;
    safe fn mallinfo2() -> Mallinfo2;
}

pub fn trim() {
    malloc_trim(0);
}

/// The bytes of all heaps and mappings that are allocated.
pub fn in_use() -> usize {
    let info = mallinfo2();
    info.uordblks.saturating_add(info.hblkhd)
}
