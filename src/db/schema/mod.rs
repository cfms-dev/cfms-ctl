//! Native schema contract registry, dialect DDL, live database schema inspector,
//! and multi-backend native upgrade engine.

pub mod ddl;
pub mod diff;
pub mod graph;
pub mod inspector;
pub mod ir;
pub mod live_ir;
pub mod migrations;
pub mod probe;
pub mod registry;
pub mod rename;
pub mod render;
pub mod risk;
pub mod static_ast;

pub use ddl::{builtin_schema_ir, create_head_schema, drop_all_cfms_tables, set_alembic_version};
pub use diff::{DiffOptions, SchemaDiffPlan, SchemaOp, diff_schemas};
pub use graph::{infer_transfer_metadata, plan_table_subset};
pub use inspector::{SchemaDriftReport, SchemaInspector};
pub use ir::{
    CanonicalType, ColumnIr, ConfidenceLevel, ExtractionSource, ForeignKeyIr, IndexIr,
    PrimaryKeyIr, ReferentialAction, SCHEMA_IR_VERSION, SchemaIr, TableIr, TableOwnership,
};
pub use live_ir::introspect_live_schema_ir;
pub use probe::{ExtractorMode, extract_code_schema_ir, load_schema_ir_file};
pub use rename::RenameConfig;
pub use render::{
    AlembicRenderOptions, SqlRenderOptions, compile_full_schema_ddl,
    render_alembic_migration_script, render_native_ddl_sql,
};
pub use risk::{RiskAuditReport, audit_diff_plan, run_live_preflight_checks};
pub use static_ast::{
    AlembicDirectoryAnalysis, analyze_alembic_directory, extract_static_schema_ir,
};
pub use migrations::{
    AlembicDirection, HybridUpgradeOptions, HybridUpgradeOutcome, StampOutcome, UpgradeStrategy,
    execute_hybrid_upgrade, execute_hybrid_upgrade_with_plan, plan_hybrid_upgrade,
    run_alembic_revision, run_alembic_upgrade_head, stamp_database_revision,
};
pub use registry::{
    APPLICATION_TABLE_NAMES, KNOWN_EXTENSION_TABLES, LATEST_SCHEMA_REVISION, ROOT_SCHEMA_REVISION,
};
