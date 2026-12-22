use sea_orm::{ConnectionTrait, DatabaseConnection};
use uuid::Uuid;

pub(crate) async fn postgres(scenario: impl AsyncFn(&DatabaseConnection)) {
    use futures_util::FutureExt;
    use sea_orm::{ConnectOptions, Database};
    let url = std::env::var("RELVO_TEST_POSTGRES_URL").expect("explicit disposable PostgreSQL URL");
    let admin = Database::connect(&url).await.unwrap();
    let schema = format!("suite_{}", Uuid::new_v4().simple());
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    let mut options = ConnectOptions::new(url);
    options
        .set_schema_search_path(schema.clone())
        .max_connections(2);
    let db = Database::connect(options).await.unwrap();
    // Always clean up the isolated schema, including an assertion failure.
    let result = std::panic::AssertUnwindSafe(scenario(&db))
        .catch_unwind()
        .await;
    db.close().await.unwrap();
    admin
        .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
    if let Err(err) = result {
        std::panic::resume_unwind(err);
    }
}
