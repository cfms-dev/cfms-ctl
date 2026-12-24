//! Core infrastructure for `cfms-ctl`: error contracts, path discovery,
//! lossless configuration management, runtime locks, and atomic file operations.

pub mod atomic;
pub mod config;
pub mod error;
pub mod lock;
pub mod paths;
pub mod time;

pub use atomic::{
    atomic_rename_with_retry, atomic_write, ensure_safe_directory_chain,
    is_symlink_or_reparse_point, is_windows_reserved_name, retry_fs_op,
};
pub use config::{
    ConfigDocument, ConfigMergeConflict, DatabaseSectionSummary, ServerConfigSummary,
    StorageProviderKind,
};
pub use error::{CfmsError, Result};
pub use lock::{RuntimeLock, ServerLockGuard};
pub use paths::WorkspacePaths;
