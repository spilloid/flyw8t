//! Upgrade both published SQLx histories without rewriting any installed row.
//! See docs/migration-lineages.md for the two historical uses of version 24.

use anyhow::{ensure, Context};
use sqlx::migrate::{AppliedMigration, Migrate, Migration, MigrationType};
use sqlx::{Connection, PgPool};

use crate::MIGRATOR;

fn plan(installed: &[AppliedMigration]) -> anyhow::Result<Vec<Migration>> {
    let mut migrations: Vec<_> = MIGRATOR.iter().cloned().collect();
    ensure!(
        migrations.windows(2).all(|p| p[0].version < p[1].version),
        "migration versions must be unique and increasing"
    );
    let rdp = migrations
        .iter()
        .find(|m| m.version == 28)
        .context("missing browser RDP migration")?;
    let legacy = installed
        .iter()
        .any(|row| row.version == 24 && row.checksum == rdp.checksum);
    if legacy {
        // Only old Flywat databases have browser RDP at 24. They get the exact
        // hosted owners SQL at 28. Keep SQL dependency order, including owners
        // before ticket handoffs. Future versions are identical on both paths.
        for migration in &mut migrations {
            migration.version = match migration.version {
                24 => 28,
                28 => 24,
                version => version,
            };
        }
    }

    // Validate the entire ledger *before* filling any gaps. SQLx ordinarily
    // verifies a checksum as it reaches that version in its apply loop.
    for row in installed {
        let version = row.version;
        let source = migrations
            .iter()
            .find(|m| m.version == version)
            .with_context(|| format!("unknown installed migration {version}"))?;
        ensure!(
            source.checksum == row.checksum,
            "checksum mismatch for migration {version}"
        );
    }
    let legacy_before_bridge = legacy && !installed.iter().any(|r| r.version == 28);
    if legacy_before_bridge {
        let versions = installed.iter().map(|r| r.version);
        ensure!(
            versions.clone().eq((1..=22).chain([24])) || versions.eq((1..=22).chain([24, 27])),
            "unexpected Flywat migration history"
        );
    } else {
        ensure!(
            installed
                .iter()
                .map(|r| r.version)
                .eq(MIGRATOR.iter().take(installed.len()).map(|m| m.version)),
            "unexpected gap in migration history"
        );
    }
    migrations.retain(|m| !installed.iter().any(|row| row.version == m.version));
    Ok(migrations)
}

pub(super) async fn run(db: &PgPool) -> anyhow::Result<()> {
    // SQLx takes a session advisory lock. Detach so a failed or cancelled
    // migration can never return a still-locked connection to the pool.
    let mut conn = db.acquire().await?.detach();
    conn.lock().await?;
    let mut tx = conn.begin().await?;
    tx.ensure_migrations_table().await?;
    if let Some(version) = tx.dirty_version().await? {
        anyhow::bail!("migration {version} is dirty");
    }
    let installed = tx.list_applied_migrations().await?;
    for migration in plan(&installed)? {
        ensure!(
            !migration.no_tx && migration.migration_type == MigrationType::Simple,
            "migration {} must be transactional and forward-only",
            migration.version
        );
        // SQLx uses a savepoint inside this transaction. Either the entire
        // upgrade, including each new SQLx record, commits or none of it does.
        tx.apply(&migration).await?;
    }
    tx.commit().await?;
    conn.unlock().await?;
    Ok(())
}
