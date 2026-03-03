//! Virtual memory manager for Windows PE emulation.
//!
//! This crate provides a page-granular virtual address space that tracks
//! regions with Windows-compatible protection flags and allocation types.
//! It is used by the PE loader and the emulated Windows API layer to
//! implement `VirtualAlloc`, `VirtualFree`, `VirtualProtect`, and
//! `VirtualQuery`.

mod address_space;
mod error;
mod protection;
mod region;

pub use address_space::*;
pub use error::*;
pub use protection::*;
pub use region::*;
