//! Multi-database backend abstraction (SQLite, MySQL, PostgreSQL), native schema
//! registry, live schema introspection, and cross-dialect data transfer.

pub mod backend;
pub mod options;
pub mod schema;
pub mod transfer;

pub use backend::{DatabaseKind, DbPool};
pub use options::{
    OptionUpdateInput, ResolvedOptionRecord, get_option, list_options, validate_option_key,
    write_options_batch,
};
pub use schema::{
    APPLICATION_TABLE_NAMES, KNOWN_EXTENSION_TABLES, LATEST_SCHEMA_REVISION, SchemaDriftReport,
    SchemaInspector, SchemaIr, StampOutcome, stamp_database_revision,
};
pub use transfer::{
    DatabaseTransferSummary, inspect_migration_readiness_with_ir,
    migrate_database_contents_with_ir,
};
