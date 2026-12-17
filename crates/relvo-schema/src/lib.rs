#![forbid(unsafe_code)]
//! Startup policy for the panel and standalone services. Only a database
//! with no user objects may be initialized. An existing database is checked
//! without running a migration or creating a missing history table.

mod catalog;
mod checks;

use sea_orm_migration::sea_query::ColumnDef;

/// Preserve signed 32-bit columns in the SQLite reference catalogue and
/// during cross-database transfer. Both backends accept int4. SQLite gives
/// it integer affinity without turning singleton IDs into rowid aliases.
#[must_use]
pub fn integer(column: &'static str) -> ColumnDef {
    sea_orm_migration::schema::custom(column, "int4")
}

#[must_use]
pub fn integer_null(column: &'static str) -> ColumnDef {
    sea_orm_migration::schema::custom_null(column, "int4")
}

use catalog::Catalog;
use sea_orm_migration::{
    DbErr, MigratorTrait, async_trait,
    sea_orm::{
        ConnectOptions, Database, DatabaseConnection, DatabaseTransaction, TransactionTrait,
    },
};

#[async_trait::async_trait]
trait Component: Send + Sync {
    fn names(&self) -> Vec<String>;
    async fn create(&self, db: &DatabaseTransaction) -> Result<(), DbErr>;
    async fn check_history(&self, db: &DatabaseTransaction) -> Result<(), DbErr>;
}

#[async_trait::async_trait]
impl<M: MigratorTrait + Sync> Component for M {
    fn names(&self) -> Vec<String> {
        M::migrations()
            .iter()
            .map(|m| m.name().to_owned())
            .collect()
    }

    async fn create(&self, db: &DatabaseTransaction) -> Result<(), DbErr> {
        M::up(db, None).await
    }

    async fn check_history(&self, db: &DatabaseTransaction) -> Result<(), DbErr> {
        if !M::get_pending_migrations_read_only(db).await?.is_empty() {
            return Err(DbErr::Migration(
                "incomplete database schema, use a fresh database or a matching backup".into(),
            ));
        }
        Ok(())
    }
}

/// One database can hold multiple sets of tables with independent history.
pub struct Schema {
    parts: Vec<Box<dyn Component>>,
}

impl Schema {
    pub fn new(migrator: impl MigratorTrait + Sync + 'static) -> Self {
        Self {
            parts: vec![Box::new(migrator)],
        }
    }

    #[must_use]
    pub fn with(mut self, migrator: impl MigratorTrait + Sync + 'static) -> Self {
        self.parts.push(Box::new(migrator));
        self
    }

    /// Manifest entries follow the same component order as initialization.
    #[must_use]
    pub fn migration_names(&self) -> Vec<String> {
        self.parts.iter().flat_map(|part| part.names()).collect()
    }

    /// Decide once for the entire database. A crash cannot leave a committed
    /// Community half of an otherwise empty Pro installation.
    pub async fn open(&self, db: &DatabaseConnection) -> Result<(), DbErr> {
        let tx = db.begin().await?;
        if catalog::is_empty(&tx).await? {
            self.create(&tx).await?;
        } else {
            self.check(&tx, false).await?;
        }
        tx.commit().await
    }

    /// Backups must already be complete, even when the input is empty.
    pub async fn verify(&self, db: &DatabaseConnection) -> Result<(), DbErr> {
        let tx = db.begin().await?;
        self.check(&tx, false).await?;
        tx.commit().await
    }

    async fn create(&self, db: &DatabaseTransaction) -> Result<(), DbErr> {
        for part in &self.parts {
            part.create(db).await?;
        }
        Ok(())
    }

    /// Check the complete source edition inside an offline conversion transaction.
    pub async fn verify_conversion_source(&self, tx: &DatabaseTransaction) -> Result<(), DbErr> {
        self.check(tx, true).await
    }

    /// Explicit offline edition conversion. Never run this from server startup.
    /// The input must contain exactly the current base schema and no extension.
    pub async fn install_extension(
        self,
        db: &DatabaseConnection,
        extension: impl MigratorTrait + Sync + 'static,
    ) -> Result<(), DbErr> {
        let tx = db.begin().await?;
        self.verify_conversion_source(&tx).await?;
        extension.create(&tx).await?;
        self.with(extension).check(&tx, true).await?;
        tx.commit().await
    }

    async fn check(&self, db: &DatabaseTransaction, exact_tables: bool) -> Result<(), DbErr> {
        for part in &self.parts {
            part.check_history(db).await?;
        }
        // Derive the contract from the build's migrations. A history row alone
        // cannot establish that a table, column or index still exists.
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let reference = Database::connect(options).await?;
        let tx = reference.begin().await?;
        self.create(&tx).await?;
        let expected = Catalog::read(&tx).await?;
        tx.rollback().await?;
        reference.close().await?;
        expected.check(&Catalog::read(db).await?, exact_tables)
    }
}
