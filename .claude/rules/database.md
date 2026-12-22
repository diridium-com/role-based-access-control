---
paths:
  - "**/*Repository.java"
  - "**/*Migrator.java"
  - "**/*Sweep.java"
  - "**/AdminRoleSeeder.java"
  - "**/RoleImportWriter.java"
  - "**/sqlmap.xml"
  - "**/*.sql"
  - "MIGRATIONS.md"
---
# Database rules

- Queries are MyBatis statements in `package/resources/sqlmap.xml`, namespace `Rbac`, key `all` (every database).
- Call one as `SqlConfig.getInstance().getSqlSessionManager().selectList(stmt("statementId"), params)`.
- Several writes that belong together use one session: `openSession(false)`, one `commit()`, and `close()` in a finally block, as `createRole` does.
- No raw JDBC outside `RbacMigrator`, which needs `DatabaseMetaData` to see which tables and columns exist. `RawJdbcTest` enforces it.
- A repository method logs an error and rethrows. Two startup steps don't: `deleteOrphanUserRoles` warns and returns 0, and the admin-role seed marks `MigrationStatus` failed. `importRoles` rethrows a `NameClash` without logging it, because the user has to fix it.
- `getUninstallStatements()` returns plain `DROP TABLE` lines. Derby has no `IF EXISTS`, and the engine runs them ignoring errors.
- Never edit an `applyVN()` step that has shipped. Follow the recipe in `MIGRATIONS.md`.
