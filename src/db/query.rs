//! Shared cross-dialect SQL query, placeholder, UUID decoding, and option parsing utilities.

use serde_json::Value;
use sqlx::{ColumnIndex, Row};
use uuid::Uuid;
use crate::core::error::{CfmsError, Result};
use crate::db::backend::DatabaseKind;

/// Render a single positional SQL placeholder for `kind` at 1-based index `idx`.
#[must_use]
pub(crate) fn placeholder(kind: DatabaseKind, idx: usize) -> String {
    match kind {
        DatabaseKind::Postgresql => format!("${idx}"),
        DatabaseKind::Sqlite | DatabaseKind::Mysql => "?".to_string(),
    }
}

/// Build `count` comma-separated SQL placeholders starting at 1-based parameter index `start`.
#[must_use]
pub(crate) fn placeholders_from(kind: DatabaseKind, start: usize, count: usize) -> String {
    match kind {
        DatabaseKind::Postgresql => (start..start + count)
            .map(|i| format!("${i}"))
            .collect::<Vec<_>>()
            .join(", "),
        DatabaseKind::Sqlite | DatabaseKind::Mysql => {
            std::iter::repeat_n("?", count).collect::<Vec<_>>().join(", ")
        }
    }
}

/// Extract a UUID from a SQLite row cell stored as either a 32/36-char string or a 16-byte BLOB.
pub(crate) fn decode_sqlite_uuid<I>(
    row: &sqlx::sqlite::SqliteRow,
    index: I,
    col_label: &str,
) -> Result<Uuid>
where
    I: ColumnIndex<sqlx::sqlite::SqliteRow> + Copy,
{
    if let Ok(raw) = row.try_get::<String, _>(index) {
        return Uuid::parse_str(raw.trim()).map_err(|e| {
            CfmsError::Database(format!("Invalid SQLite UUID in column '{col_label}': {e}"))
        });
    }
    let bytes: Vec<u8> = row.try_get(index).map_err(|e| {
        CfmsError::Database(format!(
            "Failed to decode SQLite UUID column '{col_label}': {e}"
        ))
    })?;
    Uuid::from_slice(&bytes).map_err(|e| {
        CfmsError::Database(format!(
            "Invalid SQLite binary UUID in column '{col_label}': {e}"
        ))
    })
}

/// Extract a UUID from a MySQL row cell stored as `CHAR(32)`/`VARCHAR` or `BINARY(16)`.
pub(crate) fn decode_mysql_uuid<I>(
    row: &sqlx::mysql::MySqlRow,
    index: I,
    col_label: &str,
) -> Result<Uuid>
where
    I: ColumnIndex<sqlx::mysql::MySqlRow> + Copy,
{
    if let Ok(raw) = row.try_get::<String, _>(index) {
        return Uuid::parse_str(raw.trim()).map_err(|e| {
            CfmsError::Database(format!("Invalid MySQL UUID in column '{col_label}': {e}"))
        });
    }
    let bytes: Vec<u8> = row.try_get(index).map_err(|e| {
        CfmsError::Database(format!(
            "Failed to decode MySQL UUID column '{col_label}': {e}"
        ))
    })?;
    Uuid::from_slice(&bytes).map_err(|e| {
        CfmsError::Database(format!(
            "Invalid MySQL binary UUID in column '{col_label}': {e}"
        ))
    })
}

/// Extract a native PostgreSQL `UUID` cell.
pub(crate) fn decode_postgres_uuid<I>(
    row: &sqlx::postgres::PgRow,
    index: I,
    col_label: &str,
) -> Result<Uuid>
where
    I: ColumnIndex<sqlx::postgres::PgRow> + Copy,
{
    row.try_get::<Uuid, _>(index).map_err(|e| {
        CfmsError::Database(format!(
            "Failed to decode PostgreSQL UUID column '{col_label}': {e}"
        ))
    })
}

/// Parse a strictly positive integer option (`>= 1`) stored in `options`, rejecting booleans,
/// floats, strings, nulls, and non-positive integers.
pub(crate) fn parse_positive_u64_option(
    value: &Value,
    namespace: &str,
    key: &str,
) -> Result<u64> {
    let err = || {
        CfmsError::Config(format!(
            "Option '{namespace}/{key}' must be a positive integer (>= 1)"
        ))
    };
    let Value::Number(num) = value else {
        return Err(err());
    };
    let raw = num.to_string();
    if raw.contains('.') || raw.contains('e') || raw.contains('E') || raw.starts_with('-') {
        return Err(err());
    }
    let parsed = raw.parse::<u64>().map_err(|_| err())?;
    if parsed == 0 || i64::try_from(parsed).is_err() {
        return Err(err());
    }
    Ok(parsed)
}
