//! Compare native and transferred databases by their logical constraints.
use std::collections::{BTreeMap, BTreeSet};

use sea_orm_migration::{
    DbErr,
    sea_orm::{ConnectionTrait, DbBackend, Statement},
};

fn query(db: &impl ConnectionTrait, sqlite: &str, postgres: &str) -> Result<Statement, DbErr> {
    let backend = db.get_database_backend();
    let sql = match backend {
        DbBackend::Sqlite => sqlite,
        DbBackend::Postgres => postgres,
        _ => return Err(DbErr::Migration("unsupported database backend".into())),
    };
    Ok(Statement::from_string(backend, sql))
}

pub(super) async fn is_empty(db: &impl ConnectionTrait) -> Result<bool, DbErr> {
    let stmt = query(
        db,
        "SELECT 1 FROM main.sqlite_schema WHERE name NOT GLOB 'sqlite_*' LIMIT 1",
        "SELECT 1 FROM pg_catalog.pg_class c
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = current_schema() LIMIT 1",
    )?;
    Ok(db.query_one_raw(stmt).await?.is_none())
}

#[derive(Debug, Eq, PartialEq)]
struct Column {
    kind: String,
    required: bool,
    primary_key: i64,
    default: Option<String>,
}

fn logical_type(name: &str) -> String {
    // SQLite blob(n) has no size constraint and maps to PostgreSQL bytea.
    // A declared varchar length, on the other hand, survives transfer.
    match name.split('(').next().unwrap_or(name) {
        "varchar" if name.contains('(') => name,
        "int8" | "integer" => "int8",
        "text" | "varchar" => "text",
        "bytea" | "blob" => "blob",
        "uuid" | "uuid_text" => "uuid",
        "timestamp_with_timezone_text" | "timestamptz" => "timestamptz",
        "json" | "jsonb" | "json_text" | "jsonb_text" => "json",
        "boolean" | "bool" => "bool",
        other => other,
    }
    .to_owned()
}

/// Only normalize the literal defaults emitted by our migrations and the
/// equivalent backend spellings used by the offline transfer utility.
fn default_value(kind: &str, expr: &str) -> String {
    let value = expr.trim();
    let value = value
        .strip_suffix("::character varying")
        .or_else(|| value.strip_suffix("::text"))
        .unwrap_or(value);
    if kind == "bool" {
        match value.to_ascii_lowercase().as_str() {
            "false" | "0" => return "false".to_owned(),
            "true" | "1" => return "true".to_owned(),
            _ => {}
        }
    }
    if kind == "timestamptz"
        && matches!(
            value.to_ascii_lowercase().as_str(),
            "now()" | "current_timestamp"
        )
    {
        return "current_timestamp".to_owned();
    }
    value.to_owned()
}

#[derive(Debug, Eq, PartialEq, Ord, PartialOrd)]
struct ForeignKey {
    target: String,
    update: String,
    delete: String,
    columns: Vec<(String, String)>,
}

type Indexes = BTreeMap<String, (bool, Vec<String>)>;

#[derive(Default)]
struct Table {
    columns: BTreeMap<String, Column>,
    unique: BTreeSet<Vec<String>>,
    unsupported_unique: Option<String>,
    foreign: BTreeSet<ForeignKey>,
    checks: BTreeSet<Vec<String>>,
    indexes: Indexes,
}

#[derive(Default)]
pub(super) struct Catalog {
    tables: BTreeMap<String, Table>,
}

impl Catalog {
    pub(super) async fn read(db: &impl ConnectionTrait) -> Result<Self, DbErr> {
        let columns = query(db, SQLITE_COLUMNS, POSTGRES_COLUMNS)?;
        let mut schema = Self::default();
        for row in db.query_all_raw(columns).await? {
            let table = row.try_get_by_index(0)?;
            let name = row.try_get_by_index(1)?;
            let kind = logical_type(&row.try_get_by_index::<String>(2)?);
            let primary_key = row.try_get_by_index(4)?;
            let required = row.try_get_by_index::<i64>(3)? != 0;
            let default = row
                .try_get_by_index::<Option<String>>(5)?
                .map(|expr| default_value(&kind, &expr));
            schema.tables.entry(table).or_default().columns.insert(
                name,
                Column {
                    kind,
                    required,
                    primary_key,
                    default,
                },
            );
        }
        schema.read_indexes(db).await?;
        schema.read_foreign_keys(db).await?;
        let checks = query(db, SQLITE_CHECKS, POSTGRES_CHECKS)?;
        for row in db.query_all_raw(checks).await? {
            let table = row.try_get_by_index(0)?;
            let sql = row.try_get_by_index::<String>(1)?;
            schema
                .tables
                .entry(table)
                .or_default()
                .checks
                .extend(crate::checks::expressions(
                    &sql,
                    db.get_database_backend() == DbBackend::Postgres,
                ));
        }
        Ok(schema)
    }

    async fn read_indexes(&mut self, db: &impl ConnectionTrait) -> Result<(), DbErr> {
        let indexes = query(db, SQLITE_INDEXES, POSTGRES_INDEXES)?;
        let mut grouped = BTreeMap::<(String, String, bool, bool), Vec<Option<String>>>::new();
        for row in db.query_all_raw(indexes).await? {
            let table = row.try_get_by_index(0)?;
            let name = row.try_get_by_index(1)?;
            let unique = row.try_get_by_index::<i64>(2)? != 0;
            let named = row.try_get_by_index::<i64>(4)? != 0;
            grouped
                .entry((table, name, unique, named))
                .or_default()
                .push(row.try_get_by_index(3)?);
        }
        for ((table, name, unique, named), keys) in grouped {
            let table = self.tables.entry(table).or_default();
            // A NULL key means the index cannot be described by column names
            // alone. It may be an extra performance index, but an additional
            // uniqueness rule changes which writes the database accepts.
            let Some(mut columns) = keys.into_iter().collect::<Option<Vec<_>>>() else {
                if unique {
                    table.unsupported_unique = Some(name);
                }
                continue;
            };
            if named {
                table.indexes.insert(name, (unique, columns.clone()));
            }
            if unique {
                // An inline UNIQUE can be a constraint or a backing index
                // with a generated name. Only the column set determines uniqueness.
                columns.sort();
                table.unique.insert(columns);
            }
        }
        Ok(())
    }

    async fn read_foreign_keys(&mut self, db: &impl ConnectionTrait) -> Result<(), DbErr> {
        let keys = query(db, SQLITE_FOREIGN, POSTGRES_FOREIGN)?;
        let mut grouped = BTreeMap::<(String, i64), ForeignKey>::new();
        for row in db.query_all_raw(keys).await? {
            let table = row.try_get_by_index(0)?;
            let id = row.try_get_by_index(1)?;
            let key = grouped.entry((table, id)).or_insert(ForeignKey {
                target: row.try_get_by_index(2)?,
                update: row.try_get_by_index(3)?,
                delete: row.try_get_by_index(4)?,
                columns: Vec::new(),
            });
            key.columns
                .push((row.try_get_by_index(5)?, row.try_get_by_index(6)?));
        }
        for ((table, _), key) in grouped {
            self.tables.entry(table).or_default().foreign.insert(key);
        }
        Ok(())
    }

    pub(super) fn check(&self, actual: &Self, exact_tables: bool) -> Result<(), DbErr> {
        if exact_tables && self.tables.keys().ne(actual.tables.keys()) {
            return Err(DbErr::Migration(
                "unexpected tables in edition conversion".into(),
            ));
        }
        // A Community process may share a database with independent extension tables.
        for (table, expected) in &self.tables {
            let mismatch = |part: &str| {
                DbErr::Migration(format!(
                    "database schema mismatch in table {table} ({part})"
                ))
            };
            let found = actual
                .tables
                .get(table)
                .ok_or_else(|| mismatch("missing table"))?;
            if expected.columns != found.columns {
                let column = expected
                    .columns
                    .keys()
                    .chain(found.columns.keys())
                    .find(|name| expected.columns.get(*name) != found.columns.get(*name))
                    .map_or("columns", String::as_str);
                return Err(mismatch(column));
            }
            if let Some(name) = found
                .unsupported_unique
                .as_ref()
                .or(expected.unsupported_unique.as_ref())
            {
                return Err(mismatch(&format!("unsupported UNIQUE index {name}")));
            }
            if expected.unique != found.unique {
                return Err(mismatch("UNIQUE"));
            }
            if expected.foreign != found.foreign {
                return Err(mismatch("foreign keys"));
            }
            if expected.checks != found.checks {
                return Err(mismatch("CHECK"));
            }
            for (name, columns) in &expected.indexes {
                if found.indexes.get(name) != Some(columns) {
                    return Err(DbErr::Migration(format!(
                        "database schema mismatch in index {name}"
                    )));
                }
            }
        }
        Ok(())
    }
}

const SQLITE_COLUMNS: &str = r#"SELECT t.name, c.name, lower(c.type), c."notnull", c.pk, c.dflt_value
    FROM main.sqlite_schema t JOIN pragma_table_xinfo(t.name, 'main') c
    WHERE t.type = 'table' AND t.name NOT GLOB 'sqlite_*'"#;

// Match the declared length in SQLite's reference DDL. A bounded
// varchar is narrower than either text or an unconstrained varchar.
const POSTGRES_COLUMNS: &str = "SELECT t.relname::text, a.attname::text,
    CASE WHEN ty.typname = 'varchar' AND a.atttypmod >= 4
         THEN 'varchar(' || (a.atttypmod - 4)::text || ')'
         ELSE ty.typname::text END,
    a.attnotnull::int::bigint, coalesce(k.ord, 0)::bigint, pg_get_expr(d.adbin, d.adrelid)
    FROM pg_catalog.pg_class t
    JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
    JOIN pg_catalog.pg_attribute a ON a.attrelid = t.oid
    JOIN pg_catalog.pg_type ty ON ty.oid = a.atttypid
    LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = t.oid AND d.adnum = a.attnum
    LEFT JOIN pg_catalog.pg_index p ON p.indrelid = t.oid AND p.indisprimary
    LEFT JOIN LATERAL unnest(p.indkey) WITH ORDINALITY k(num,ord) ON k.num = a.attnum
    WHERE n.nspname = current_schema() AND t.relkind IN ('r','p')
      AND a.attnum > 0 AND NOT a.attisdropped";

// Keep unsupported keys in the result set. Otherwise a partial or
// expression UNIQUE index would disappear from the schema comparison.
const SQLITE_INDEXES: &str = r#"SELECT t.name, i.name, i."unique",
        CASE WHEN i.partial = 0 AND upper(c.coll) = 'BINARY' THEN c.name END, i.origin = 'c'
    FROM main.sqlite_schema t JOIN pragma_index_list(t.name, 'main') i
    JOIN pragma_index_xinfo(i.name, 'main') c
    WHERE t.type = 'table' AND c."key" = 1
      AND (i.origin IN ('c','u') OR (i.origin = 'pk' AND upper(c.coll) <> 'BINARY'))
    ORDER BY t.name, i.name, c.seqno"#;

const POSTGRES_INDEXES: &str = "SELECT t.relname::text, i.relname::text,
    x.indisunique::int::bigint,
    CASE WHEN x.indisvalid AND x.indisready AND x.indimmediate
           AND x.indpred IS NULL AND x.indexprs IS NULL
           AND NOT COALESCE((to_jsonb(x)->>'indnullsnotdistinct')::boolean, false)
           AND k.coll = a.attcollation AND a.attcollation = ty.typcollation
           AND op.opcdefault
         THEN a.attname::text END, 1::bigint
    FROM pg_catalog.pg_index x
    JOIN pg_catalog.pg_class t ON t.oid = x.indrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
    JOIN pg_catalog.pg_class i ON i.oid = x.indexrelid
    JOIN LATERAL unnest(x.indkey, x.indcollation, x.indclass)
        WITH ORDINALITY k(num,coll,opclass,ord) ON true
    LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid = t.oid AND a.attnum = k.num
    LEFT JOIN pg_catalog.pg_type ty ON ty.oid = a.atttypid
    LEFT JOIN pg_catalog.pg_opclass op ON op.oid = k.opclass
    WHERE n.nspname = current_schema() AND NOT x.indisprimary AND k.ord <= x.indnkeyatts
    ORDER BY t.relname, i.relname, k.ord";

const SQLITE_FOREIGN: &str = r#"SELECT t.name, f.id, f."table", f.on_update, f.on_delete, f."from", f."to"
    FROM main.sqlite_schema t JOIN pragma_foreign_key_list(t.name, 'main') f
    WHERE t.type = 'table' AND t.name NOT GLOB 'sqlite_*'
    ORDER BY t.name, f.id, f.seq"#;

const POSTGRES_FOREIGN: &str = "SELECT t.relname::text, f.oid::bigint, r.relname::text,
    CASE f.confupdtype WHEN 'c' THEN 'CASCADE' WHEN 'r' THEN 'RESTRICT' WHEN 'n' THEN 'SET NULL'
        WHEN 'd' THEN 'SET DEFAULT' ELSE 'NO ACTION' END,
    CASE f.confdeltype WHEN 'c' THEN 'CASCADE' WHEN 'r' THEN 'RESTRICT' WHEN 'n' THEN 'SET NULL'
        WHEN 'd' THEN 'SET DEFAULT' ELSE 'NO ACTION' END,
    a.attname::text, b.attname::text
    FROM pg_catalog.pg_constraint f
    JOIN pg_catalog.pg_class t ON t.oid = f.conrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
    JOIN pg_catalog.pg_class r ON r.oid = f.confrelid AND r.relnamespace = t.relnamespace
    JOIN LATERAL unnest(f.conkey, f.confkey) WITH ORDINALITY k(src,dst,ord) ON true
    JOIN pg_catalog.pg_attribute a ON a.attrelid = t.oid AND a.attnum = k.src
    JOIN pg_catalog.pg_attribute b ON b.attrelid = r.oid AND b.attnum = k.dst
    WHERE n.nspname = current_schema() AND f.contype = 'f' AND f.convalidated
    ORDER BY t.relname, f.oid, k.ord";

const SQLITE_CHECKS: &str = "SELECT name, sql FROM main.sqlite_schema
    WHERE type = 'table' AND name NOT GLOB 'sqlite_*' AND sql IS NOT NULL";

const POSTGRES_CHECKS: &str = "SELECT t.relname::text, pg_get_constraintdef(f.oid)
    FROM pg_catalog.pg_constraint f
    JOIN pg_catalog.pg_class t ON t.oid = f.conrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
    WHERE n.nspname = current_schema() AND f.contype = 'c' AND f.convalidated";
