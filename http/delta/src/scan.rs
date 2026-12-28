// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::Result;
pub const VERIFIED: u32 = 0;
pub const MISMATCH: u32 = 1;
pub const MISSING: u32 = 2;
pub const UNREADABLE: u32 = 3;
pub const UNCHECKED: u32 = 4;

/// Half-open, group aligned. Input status 0 requests the reader.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Extent {
    pub offset: u64,
    pub len: u64,
    pub status: u32,
}

pub trait ScanReader {
    /// Return the actual count. A short read makes only incomplete groups unreadable.
    fn read_at(&mut self, at: u64, buf: &mut [u8]) -> Result<usize>;
    fn run(&mut self, range: Extent, needs_download: bool) -> Result<()>;
    fn progress(&mut self, _done: u64, _total: u64) -> Result<()> {
        Ok(())
    }
}
