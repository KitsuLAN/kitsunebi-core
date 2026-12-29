// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pinned, read-only sources. All responses are verified by Session.
use crate::{Client, Error, Result};
use kitsunebi_core::tree::{self, Step};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    ops::Range,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

#[derive(Clone, Debug)]
pub struct Control {
    pub deadline: Option<Instant>,
    pub(crate) epoch: Arc<AtomicU64>,
    pub(crate) start: u64,
}
impl Control {
    pub fn check(&self) -> Result<()> {
        if self.epoch.load(Ordering::Acquire) != self.start {
            return Err(Error::Cancelled);
        }
        if self.deadline.is_some_and(|t| Instant::now() >= t) {
            return Err(Error::Transport);
        }
        Ok(())
    }
}

pub(crate) struct Checked<'a>(pub Box<dyn Read + 'a>, pub Control);
impl Read for Checked<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.1.check().map_err(io::Error::other)?;
        let n = self.0.read(buf)?;
        self.1.check().map_err(io::Error::other)?;
        if n > buf.len() {
            return Err(io::Error::other(Error::Invalid));
        }
        Ok(n)
    }
}

#[derive(Clone, Debug)]
pub struct RangeRequest {
    pub root: [u8; 32],
    pub size: u64,
    pub range: Range<u64>,
    pub control: Control,
}

/// Return the verified wire format (size prefix, parent pairs and leaves).
/// The caller checks this stream independently, including EOF.
pub trait RangeSource: Send + Sync {
    fn open(&self, request: RangeRequest) -> Result<Box<dyn Read + '_>>;
    /// Optional full outboard for import and diagnostics.
    fn outboard(&self, _dst: &mut [u8], _control: &Control) -> Result<()> {
        Err(Error::Invalid)
    }
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Part {
    Data = 0,
    Outboard = 1,
}

/// Read from a single immutable object and its raw post-order outboard.
/// Short positive reads are allowed, zero means EOF.
pub trait ReadAt: Send + Sync {
    fn read_at(&self, part: Part, offset: u64, dst: &mut [u8]) -> Result<usize>;
}

pub struct FileSource {
    data: Mutex<File>,
    tree: Option<Mutex<File>>,
}
impl FileSource {
    pub fn new(data: &Path, outboard: Option<&Path>, size: u64) -> Result<Self> {
        let open = |p: &Path, n: u64| -> Result<Mutex<File>> {
            let f = File::open(p)?;
            if f.metadata()?.len() != n {
                return Err(Error::Integrity);
            }
            Ok(Mutex::new(f))
        };
        let len = tree::outboard_len(size);
        if len > 0 && outboard.is_none() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            data: open(data, size)?,
            tree: outboard.map(|p| open(p, len)).transpose()?,
        })
    }
}
impl ReadAt for FileSource {
    fn read_at(&self, part: Part, offset: u64, dst: &mut [u8]) -> Result<usize> {
        let mut f = match part {
            Part::Data => &self.data,
            Part::Outboard => self.tree.as_ref().ok_or(Error::Invalid)?,
        }
        .lock()
        .unwrap();
        f.seek(SeekFrom::Start(offset))?;
        Ok(f.read(dst)?)
    }
}

fn read_some(source: &dyn ReadAt, part: Part, off: u64, dst: &mut [u8]) -> Result<usize> {
    match source.read_at(part, off, dst)? {
        0 => Err(Error::Io(io::ErrorKind::UnexpectedEof.into())),
        n if n > dst.len() => Err(Error::Invalid),
        n => Ok(n),
    }
}

impl<T: ReadAt> RangeSource for T {
    fn open(&self, request: RangeRequest) -> Result<Box<dyn Read + '_>> {
        let RangeRequest { size, range, .. } = request;
        if range.start > range.end || range.end > size || range.end - range.start > 4 << 20 {
            return Err(Error::Invalid);
        }
        let steps = if size == 0 {
            Vec::new()
        } else {
            tree::plan(size, range.start, range.end).2
        };
        Ok(Box::new(Encoded {
            source: self,
            prefix: io::Cursor::new(size.to_le_bytes()),
            steps: steps.into_iter(),
            pending: None,
        }))
    }
    fn outboard(&self, dst: &mut [u8], control: &Control) -> Result<()> {
        let mut pos = 0;
        while pos < dst.len() {
            control.check()?;
            let end = (pos + tree::GROUP).min(dst.len());
            pos += read_some(self, Part::Outboard, pos as u64, &mut dst[pos..end])?;
        }
        Ok(())
    }
}

struct Encoded<'a> {
    source: &'a dyn ReadAt,
    prefix: io::Cursor<[u8; 8]>,
    steps: std::vec::IntoIter<Step>,
    pending: Option<(Part, u64, usize)>,
}
impl Read for Encoded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.prefix.read(buf)?;
        if n > 0 {
            return Ok(n);
        }
        let (part, offset, len) = match self.pending.take() {
            Some(p) => p,
            None => match self.steps.next() {
                None => return Ok(0),
                Some(Step::Parent(at)) => (Part::Outboard, at, 64),
                Some(Step::Leaf(at, n)) => (Part::Data, at, n),
            },
        };
        let take = buf.len().min(len);
        let n = read_some(self.source, part, offset, &mut buf[..take]).map_err(io::Error::other)?;
        if n < len {
            self.pending = Some((part, offset + n as u64, len - n));
        }
        Ok(n)
    }
}

pub(crate) struct HttpSource<'a> {
    pub client: &'a Client,
    pub path: &'a str,
    pub token: Option<&'a str>,
}
impl RangeSource for HttpSource<'_> {
    fn open(&self, request: RangeRequest) -> Result<Box<dyn Read + '_>> {
        let r = request.range;
        let header = (r.end > 0).then(|| format!("bytes={}-{}", r.start, r.end - 1));
        let response = self
            .client
            .open_get(self.path, self.token, header.as_deref())?;
        Ok(Box::new(response.into_body().into_reader()))
    }
}
