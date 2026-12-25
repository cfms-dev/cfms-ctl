//! Shared archive safety primitives (bounded stream reading, SHA-256 hex validation,
//! and safe archive member path validation) reused across deployment and extension packages.

use std::io::{self, Read};
use std::path::Path;
use crate::core::atomic::is_windows_reserved_name;
use crate::core::error::{CfmsError, Result};

/// Bounded `Read` adapter that rejects any stream attempting to yield more than `limit` bytes.
pub(crate) struct BoundedRead<R> {
    inner: R,
    remaining: u64,
    limit: u64,
}

impl<R> BoundedRead<R> {
    #[must_use]
    pub(crate) fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
            limit,
        }
    }

    pub(crate) fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for BoundedRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            let n = self.inner.read(&mut probe)?;
            if n > 0 {
                return Err(io::Error::other(format!(
                    "Archive stream exceeded {}-byte decompressed safety limit",
                    self.limit
                )));
            }
            return Ok(0);
        }
        let max_read = (buf.len() as u64).min(self.remaining) as usize;
        let n = self.inner.read(&mut buf[..max_read])?;
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// Validate and normalize a 64-character hexadecimal SHA-256 digest to lowercase.
pub(crate) fn validate_sha256_hex(raw: &str, context: &str) -> Result<String> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CfmsError::ArchiveIntegrity(format!(
            "Invalid SHA-256 digest in {context}: expected 64 hex characters, got '{raw}'"
        )));
    }
    Ok(normalized)
}

/// Validate a raw archive member path against traversal, absolute paths, NTFS alternate data
/// streams (`:`), NUL bytes, trailing spaces/dots, and Windows DOS device names.
pub(crate) fn validate_archive_member_path(
    raw: &str,
    is_dir: bool,
    package_path: &Path,
) -> Result<String> {
    let err = || {
        CfmsError::ArchiveIntegrity(format!(
            "Archive '{}' contains unsafe member path '{raw}'",
            package_path.display()
        ))
    };
    if raw.is_empty()
        || raw.contains('\\')
        || raw.contains('\0')
        || raw.contains(':')
        || raw.starts_with('/')
    {
        return Err(err());
    }
    let trimmed = if is_dir {
        raw.trim_end_matches('/')
    } else {
        if raw.ends_with('/') {
            return Err(err());
        }
        raw
    };
    if trimmed.is_empty() {
        return Ok(String::new());
    }

    let mut clean = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.ends_with(' ')
            || seg.ends_with('.')
            || is_windows_reserved_name(seg)
        {
            return Err(err());
        }
        clean.push(seg);
    }
    Ok(clean.join("/"))
}
