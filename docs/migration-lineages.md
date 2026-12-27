# Upgrading Flyw8t and Flywat databases

The server embeds its migrations and applies them at startup. Use the server for the upgrade. A raw `sqlx migrate run` against the source directory cannot recognize both historical uses of version 24.

| Starting database | Existing successful versions | Newly applied through version 28 |
| --- | --- | --- |
| Empty installation | None | 1–28 in source order |
| Flyw8t v0.3.0 | 1–21 | 22–28 |
| Main at `1ea7b92` | 1–27 with hosted owners at 24 | 28, browser RDP |
| Flywat at `083f19c` | 1–22, 24 browser RDP and 27 desktop policy | 23, 28 hosted owners, 25 and 26 |
| Earlier Flywat with browser RDP | 1–22 and 24 browser RDP | 23, 28 hosted owners, 25, 26 and 27 |

Flywat shipped browser RDP as version 24. The same SQL appears byte-for-byte in `migrations/0028_browser_rdp.sql`. Main used 24 for hosted workspace owners. The server identifies the old Flywat ledger by the exact SQLx checksum at 24. Only on that lineage it maps the existing browser RDP migration to 24 and the hosted owner migration to 28. It preserves every original SQLx row, including installation time and checksum. It applies the owner SQL before the subsequent hosted changes.

All paths converge on the same logical columns, indexes and constraints. PostgreSQL appends columns in installation order, so use column names in SQL and imports. Reserve a single shared sequence for additions starting at 29. Keep all historical SQL unchanged and use transactional forward migrations.

## Before rollout

1. Check the server's release digest and record the current database ledger. Do not infer lineage from the maximum version alone.

   ```sql
   BEGIN READ ONLY;
   SELECT version, description, success, encode(checksum, 'hex')
     FROM _sqlx_migrations ORDER BY version;
   COMMIT;
   ```

   Compare the results to [the pinned historical checksums](../crates/flyw8t-server/tests/fixtures/migration-history.txt). For a Flywat ledger with browser RDP at 24, read the 28 entry as 24 and the 24 entry as 28. A bridged database should contain both with their historical assignments.

2. Run the regression against a **disposable PostgreSQL instance**. Set `FLYW8T_TEST_DATABASE_URL` privately to an administrative database on that instance. The harness creates fresh databases using generated names.

   ```sh
   cargo test --locked -p flyw8t-server --test migration_lineages -- --include-ignored --test-threads=1
   ```

   Require the immutable ledger, fresh install and upgrades, failure rollback and competing-start tests to pass. They use synthetic accounts, authentication state, enrollment and device credentials. They also verify that unknown checksums, dirty or incomplete history, unknown versions and DDL failures cannot commit a partial upgrade.

3. Drain support and desktop sessions. Quiesce writes and take a private, consistent backup. Verify restore into a separate isolated database before promotion. Retain the old server image and its configuration with the backup. Keep exports, credentials and recovery material outside Git and CI artifacts.
4. Start the qualified server. It takes SQLx's PostgreSQL advisory lock, checks **every** applied checksum before applying any SQL migration, then commits the pending migration batch as one transaction. Check readiness, installed versions, authentication, existing device reconnection, application behavior and release identity before reopening traffic.

## Failure and recovery

If startup rejects the ledger, preserve the error and compare it with the recorded ledger. Never delete rows, rewrite checksums, suppress a mismatch or manually mark a migration applied. An aborted upgrade leaves the pre-upgrade migration history intact.

If the upgrade committed and a later check fails, stop the new server and preserve the failed database for investigation. Restore the verified pre-upgrade backup into a separate database, start the previous image against that restore, and verify the old ledger, credentials, device reconnects and health before redirecting traffic. An older server can reject new migration versions. A restore to the earlier snapshot also loses later writes, so reconcile any intervening activity before cutover.
