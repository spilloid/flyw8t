//! Exercise the server's real startup against both deployed SQLx ledgers.
//! The test harness always creates new databases. Never point it at a live server.

mod common;

use common::{fresh_database, test_config};
use flyw8t_server::{auth, init, MIGRATOR};
use sqlx::{migrate::Migrate, PgPool};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum History {
    Production030,
    Main27,
    Flywat,
}

// The source fixture pins SQLx checksums from v0.3.0 (1..21), main 1ea7b92
// (22..27), and the old 24 from Flywat 083f19c (now 28).
#[test]
fn published_migrations_are_immutable() {
    let actual = MIGRATOR
        .iter()
        .take_while(|m| m.version <= 28)
        .map(|m| {
            format!(
                "{} {} {}",
                m.version,
                hex::encode(&m.checksum),
                m.description
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        actual,
        include_str!("fixtures/migration-history.txt").trim()
    );
}

async fn fixture(history: History) -> (String, PgPool) {
    let url = fresh_database().await;
    let pool = PgPool::connect(&url).await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    conn.ensure_migrations_table().await.unwrap();
    for version in 1..=27 {
        match history {
            History::Production030 if version > 21 => break,
            History::Flywat if matches!(version, 23 | 25 | 26) => continue,
            _ => {}
        }
        let source = if history == History::Flywat && version == 24 {
            28
        } else {
            version
        };
        let mut migration = MIGRATOR
            .iter()
            .find(|m| m.version == source)
            .unwrap()
            .clone();
        migration.version = version;
        conn.apply(&migration).await.unwrap();
    }
    drop(conn);
    (url, pool)
}

async fn seed(db: &PgPool, history: History) {
    let password = auth::hash_password(common::ADMIN_PASSWORD).unwrap();
    sqlx::query(
        "INSERT INTO users (email, display_name, password_hash, role, totp_secret, totp_enabled_at)
         VALUES ('upgrade@example.test', 'Upgrade', $1, 'admin', repeat('a', 20)::bytea, now())",
    )
    .bind(password)
    .execute(db)
    .await
    .unwrap();
    sqlx::raw_sql(
        "INSERT INTO organizations (name) VALUES ('Upgrade');
         INSERT INTO sessions (user_id, token_hash, csrf_token, expires_at, auth_method)
            SELECT id, repeat('b', 32)::bytea, 'placeholder', now()+interval '1 hour', 'oidc' FROM users;
         INSERT INTO webauthn_credentials (user_id, credential_id, public_key, name)
            SELECT id, 'synthetic'::bytea, repeat('c', 65)::bytea, 'Upgrade' FROM users;
         INSERT INTO enrollment_tokens (organization_id, token_hash, created_by, expires_at, max_uses, uses)
            SELECT o.id, repeat('d', 32)::bytea, u.id, now()+interval '1 hour', 2, 1 FROM organizations o, users u;
         INSERT INTO devices (organization_id, hostname, os_family, enrolled_via)
            SELECT organization_id, 'upgrade.example.test', 'linux', id FROM enrollment_tokens;
         INSERT INTO device_credentials (device_id, algorithm, public_key)
            SELECT id, 'ed25519', repeat('e', 32)::bytea FROM devices;",
    )
    .execute(db)
    .await
    .unwrap();
    match history {
        History::Flywat => {
            sqlx::query("INSERT INTO browser_rdp_connections SELECT id, 'https://rdp.example.test', 'existing' FROM devices")
                .execute(db).await.unwrap();
        }
        History::Main27 => {
            sqlx::raw_sql(
                "UPDATE organizations SET hosted_workspace_id = gen_random_uuid();
                 UPDATE sessions SET provider_mfa_verified = true;
                 INSERT INTO hosted_workspace_owners
                   SELECT hosted_workspace_id, 'https://issuer.example.test', 'existing' FROM organizations;",
            )
            .execute(db)
            .await
            .unwrap();
        }
        History::Production030 => {}
    }
}

// PostgreSQL compares every original field (including IDs and authentication
// bytes). Only additive fields may differ. Never write fixture data to logs.
async fn verify_data(db: &PgPool, history: History) {
    let mut tables = vec![
        "organizations",
        "users",
        "sessions",
        "webauthn_credentials",
        "enrollment_tokens",
        "devices",
        "device_credentials",
    ];
    match history {
        History::Main27 => tables.push("hosted_workspace_owners"),
        History::Flywat => tables.push("browser_rdp_connections"),
        History::Production030 => {}
    }
    for table in tables {
        let unchanged: bool = sqlx::query_scalar(&format!(
            "SELECT count(*) = 1 AND bool_and(to_jsonb(current_row) @> to_jsonb(original))
             FROM {table} current_row CROSS JOIN before_upgrade.{table} original"
        ))
        .fetch_one(db)
        .await
        .unwrap();
        assert!(unchanged, "{history:?} failed to preserve {table}");
    }
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users")
        .fetch_one(db)
        .await
        .unwrap();
    assert!(auth::verify_password(&hash, common::ADMIN_PASSWORD));
    let mfa: bool = sqlx::query_scalar("SELECT provider_mfa_verified FROM sessions")
        .fetch_one(db)
        .await
        .unwrap();
    assert_eq!(mfa, history == History::Main27);
    let unchanged: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT * FROM before_upgrade._sqlx_migrations
                            EXCEPT SELECT * FROM _sqlx_migrations)",
    )
    .fetch_one(db)
    .await
    .unwrap();
    assert!(unchanged, "{history:?} changed an installed migration");
}

// Compare logical schema. PostgreSQL appends new columns in installation order.
async fn schema(db: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT format('%s %s %s %s %s', table_name, column_name, data_type, is_nullable, column_default)
           FROM information_schema.columns WHERE table_schema='public'
         UNION ALL
         SELECT indexdef FROM pg_indexes WHERE schemaname='public'
         UNION ALL
         SELECT format('%s %s', conrelid::regclass, pg_get_constraintdef(oid))
           FROM pg_constraint WHERE connamespace='public'::regnamespace ORDER BY 1",
    )
    .fetch_all(db)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn fresh_production_main_and_flywat_converge_and_restart() {
    let fresh = init(test_config(&fresh_database().await)).await.unwrap();
    let expected = schema(&fresh.db).await;
    fresh.db.close().await;
    for history in [History::Production030, History::Main27, History::Flywat] {
        let (url, db) = fixture(history).await;
        seed(&db, history).await;
        sqlx::raw_sql(
            "CREATE SCHEMA before_upgrade;
             DO $$ DECLARE t record; BEGIN
               FOR t IN SELECT tablename FROM pg_tables WHERE schemaname='public'
               LOOP EXECUTE format('CREATE TABLE before_upgrade.%I AS TABLE public.%I', t.tablename, t.tablename);
               END LOOP;
             END $$;",
        )
        .execute(&db)
        .await
        .unwrap();
        let mut config = test_config(&url);
        config.bootstrap_admin = None;
        let first = init(config.clone()).await.unwrap();
        first.db.close().await;
        assert_eq!(schema(&db).await, expected, "{history:?}");
        verify_data(&db, history).await;
        let previous = ledger(&db).await;
        assert_eq!(previous.len(), MIGRATOR.iter().count());
        let again = init(config).await.unwrap();
        again.db.close().await;
        assert_eq!(ledger(&db).await, previous);
        verify_data(&db, history).await;
        db.close().await;
    }
}

async fn ledger(db: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT row_to_json(m)::text FROM _sqlx_migrations m ORDER BY version")
        .fetch_all(db)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn unexpected_history_and_failed_ddl_leave_no_partial_upgrade() {
    for fault in [
        "UPDATE _sqlx_migrations SET checksum = 'unknown' WHERE version=24",
        "UPDATE _sqlx_migrations SET checksum = 'unknown' WHERE version=27",
        "UPDATE _sqlx_migrations SET version=9999 WHERE version=27",
        "UPDATE _sqlx_migrations SET success=false WHERE version=24",
        "DELETE FROM _sqlx_migrations WHERE version=21",
        // Aborts partway through the bridge, after migration 23.
        "CREATE TABLE hosted_workspace_owners (sentinel int)",
    ] {
        let (url, db) = fixture(History::Flywat).await;
        sqlx::query(fault).execute(&db).await.unwrap();
        let before = (schema(&db).await, ledger(&db).await);
        assert!(init(test_config(&url)).await.is_err(), "{fault}");
        assert_eq!(before, (schema(&db).await, ledger(&db).await), "{fault}");
        db.close().await;
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn competing_starts_share_one_upgrade() {
    let (url, db) = fixture(History::Flywat).await;
    let mut config = test_config(&url);
    config.bootstrap_admin = None;
    let (a, b) = tokio::join!(init(config.clone()), init(config));
    a.unwrap().db.close().await;
    b.unwrap().db.close().await;
    assert_eq!(ledger(&db).await.len(), MIGRATOR.iter().count());
    db.close().await;
}
