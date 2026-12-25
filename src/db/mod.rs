//! Multi-database backend abstraction (SQLite, MySQL, PostgreSQL), native schema
//! registry, live schema introspection, and cross-dialect data transfer.

pub mod backend;
pub mod options;
pub(crate) mod query;
pub mod schema;
pub mod transfer;

pub use backend::{DatabaseKind, DbPool};
pub use options::{
    OptionUpdateInput, ResolvedOptionRecord, get_option, list_options, validate_option_key,
    write_options_batch,
};
