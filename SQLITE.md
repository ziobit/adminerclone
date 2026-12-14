# SQLite backend (v1.23.0)

`index.php` remains the only production application file. MySQL and MariaDB continue to use `mysqli`, including their existing administration tools. SQLite uses PHP's `PDO_SQLite` extension; **PDO MySQL is not used**. The SQLite adapter buffers query results, like the existing buffered MySQL path.

PDO_SQLite is intentional: on supported older PHP versions, the native `SQLite3` result API truncates TEXT containing embedded NUL characters. The SQLite adapter preserves those bytes as well as BLOB values.

## Enable SQLite

Requirements: PHP 7.4+, PDO_SQLite, and an existing initialized SQLite 3 database. On Debian/Ubuntu, `php-sqlite3` normally supplies PDO_SQLite too. The existing PHP extensions used by the application, including sessions, JSON and ctype, are still needed. The test fixture builder additionally uses SQLite3; production does not require it.

1. Put database files in a dedicated directory **outside the document root and application directory**. Give the PHP process read/write access to the files and directory (SQLite may need journal/WAL sidecars). Restrict access by other operating-system users. Back up databases before using any administration tool.
2. Configure the PHP process environment with `MS_SQLITE_ROOT` (an absolute private directory) and `MS_SQLITE_PASSWORD_HASH` (a `password_hash()` result). Both are required. Constants of the same names supplied by a trusted server bootstrap are also supported. No source edit is needed when using environment variables.
3. Select **SQLite** on the login form, enter an existing filename relative to the configured root (or its full path within that root), and enter the administrator password.

Example hash generation, reading the password from standard input rather than putting it into shell history:

```sh
php -r '$password = rtrim(fgets(STDIN), "\r\n"); echo password_hash($password, PASSWORD_DEFAULT), PHP_EOL;'
```

Example environment values (use the generated hash, with single quotes to preserve dollar signs):

```sh
export MS_SQLITE_ROOT='/srv/private/adminer-databases'
export MS_SQLITE_PASSWORD_HASH='<generated password hash>'
```

Set these on the actual Apache/PHP-FPM process using your hosting configuration. Shell exports alone do not change an already running web server's environment. SQLite has no native username/password system: this password protects access through this application. It does not encrypt the database file. The existing recommendation to restrict the application by HTTPS and web-server authentication or IP remains applicable.

No file is created by login. Missing files, uninitialized files, URI paths, memory databases, out-of-root symlinks and public database files are rejected. PDO opens existing files with READWRITE and without CREATE. Rotating the configured password hash invalidates existing SQLite sessions on their next connection. Every connection revalidates the canonical path against the configured root.

## Implemented

- Engine selection with legacy MySQL sessions defaulting to MySQL.
- Driver boundary for connections, result handling, quoting, prepared values and metadata. Existing `mysqli` SQL remains native; user SQL is not translated into another dialect.
- SQLite table/view discovery, declared types and storage affinities, defaults, generated columns, primary-key positions, indexes, foreign keys and trigger definitions. Structure pages use `sqlite_master` and PRAGMAs, not fabricated MySQL metadata.
- Existing table/card browsing, comparison/text/NULL filters, global search, aggregates, sorting, pagination and Show more.
- Inserts, updates, deletes, selected-row deletes, bulk updates and individual row cloning. Values use native bound parameters; BLOBs use explicit binary binding. Insert forms can omit a column with **Use default SQL**. Generated columns are excluded from writes.
- Full signed 64-bit INTEGER PRIMARY KEY values, composite keys and WITHOUT ROWID tables. Nullable SQLite primary keys fall back to an unshadowed implicit rowid, so duplicate or NULL keys cannot cause multi-row edits/deletes. Typed key identities preserve TEXT/BLOB distinctions and REAL precision, including on PHP 7.4. The internal identity is hidden from displayed columns; unchanged cells retain their SQLite storage classes.
- Read-only views. If all implicit rowid names are shadowed and no guaranteed non-NULL primary key exists, the table is browse-only; use SQL for deliberate changes.
- Native SQLite SQL execution, multiple statements, transaction commands, CTEs, trigger bodies, result limits, errors and query history. Parameters respect SQLite quoting and comment rules. **Explain SQL** uses `EXPLAIN QUERY PLAN`; manually entered `EXPLAIN` remains available for bytecode inspection.
- **Explain query plan** on the grid uses the exact displayed query, including filters, aggregation, sort, LIMIT and OFFSET. The SQL and raw SQLite plan columns are shown together; no version-dependent parsing or execution of the explained statement.
- Database and result exports: streaming SQL/CSV/TSV, optional server-side ZIP, and the existing browser-side spreadsheets. Table/card export supports current-page or all-matching-row scope. Internal row-identity helper columns are never exported as user fields.
- Preview-and-map CSV/TSV/JSON imports, with the existing browser-side Excel conversion. Insert, unambiguous keyed update and primary-key upsert use prepared values. Failed rows and their trigger effects are rolled back with savepoints; rejected rows can be downloaded. Transaction-level failures roll back the whole import.
- SQL dump restoration through **Import → Restore SQLite SQL**, with explicit confirmation, an atomic transaction and a foreign-key check before commit.
- Built-in **Diagnostics** in the normal release, retaining the regression-test warning. Ten checks run exclusively in a separate disposable private SQLite file, then remove that file and its sidecars. Reports remain scoped to the logged-in SQLite file.
- Existing profiles, table/column presentation settings, saved searches, saved views and virtual foreign keys. MySQL profile/presence identifiers are unchanged. SQLite configuration is isolated by canonical database path.

Foreign-key enforcement is enabled on every SQLite connection; the busy timeout is five seconds. SQL expressions remain an explicit administrator option. SQLite's dynamic types are preserved: declared `TINYINT`/`VARCHAR(n)` do not acquire MySQL width or length restrictions. SQLite itself enforces STRICT tables and constraints supported by the installed SQLite library.

The SQL editor intentionally refuses ATTACH/DETACH, VACUUM INTO, extension/filesystem functions and PRAGMAs outside a small read-only allowlist. This boundary also covers prepared statements and EXPLAIN-prefixed PRAGMAs on PHP 7.4, where SQLite's authorizer API is unavailable. Only the selected file is accessible through the editor.

## Guided table creation (v1.22.0)

Open **Database → Create table** to define a new ordinary SQLite table. The application remains a single `index.php`; the MySQL/MariaDB creation form and `mysqli` path are unchanged.

1. Enter a table name and optionally enable STRICT (SQLite 3.37+) or WITHOUT ROWID.
2. Add up to 50 columns using INTEGER, TEXT, REAL, BLOB, NUMERIC or ANY. Column cards have touch-sized add, remove and up/down controls. Primary-key columns form a composite key in their displayed order and are explicitly NOT NULL. A single INTEGER primary key generates IDs without requiring AUTOINCREMENT; the optional AUTOINCREMENT flag prevents reuse and cannot be combined with composite keys or WITHOUT ROWID.
3. Choose no default, NULL, literal text (including an empty string), a number, a current UTC date/time keyword, or an advanced SQL expression. Enable NOT NULL and UNIQUE, or expand the additional constraints for CHECK, BINARY/NOCASE/RTRIM collation and a single-column foreign key. Parent choices include single-column primary keys and table-declared UNIQUE columns, plus self references. Foreign keys offer NO ACTION, RESTRICT, CASCADE, SET NULL and SET DEFAULT; values still need to satisfy the parent constraint when those actions run.
4. Select **Preview SQL**. The server builds and validates the statement with SQLite `EXPLAIN` without executing DDL. The table has not been created at this point. Review the SQL and destination filename, tick the explicit execution confirmation, then select **Confirm and create table**. The new Structure page opens after success.

The confirmation uses a single-use, session-held definition scoped to the canonical SQLite file, with a 15-minute expiry and at most five pending previews. It ignores posted SQL, revalidates before execution, requires CSRF and confirmation, and never uses DROP, ALTER or IF NOT EXISTS. Existing objects are not replaced. Editing the form hides the old confirmation and requires a new preview. Missing end-of-form markers reject truncated requests instead of silently creating fewer columns. Invalid definitions retain form values for correction.

Custom declared types, generated columns, composite UNIQUE or foreign-key constraints, custom conflict clauses and standalone indexes remain SQL-editor operations. SQLite's native runtime rules apply. For example, STRICT excludes NUMERIC and NOCASE folds ASCII only.

## Visual schema editing (v1.23.0)

Open **Database → Structure** for an ordinary table. Choose one change, select **Preview SQL** and review the filename, target table, exact SQL and dependencies. To apply it, tick the confirmation box and select **Confirm and apply change**. The updated Structure page opens after success. Editing a field hides the confirmation until you preview again.

| Action | SQLite version | Scope |
| --- | --- | --- |
| Add column | 3.2.0+ | Append one column with a supported type, optional collation, NOT NULL and a literal default. |
| Rename column | 3.25.0+ | Choose an existing, non-generated column and enter a new name. |
| Rename table | 3.26.0+ | The editor requires modern SQLite reference rewriting for foreign keys, triggers and views. |

The editor uses the connected SQLite library version. Renames require legacy ALTER mode to be off. Each operation generates one [native ALTER TABLE statement](https://www.sqlite.org/lang_altertable.html). The editor never rebuilds a table or copies data. It excludes views, internal objects, virtual tables and their shadow tables. Before SQLite 3.37, tables with a virtual table's name followed by an underscore are also excluded as possible shadow tables.

**Adding a column.** Existing rows read the new default, or NULL when no default is set. Choose no default, NULL, literal text (including an empty string) or a finite number. NOT NULL requires text or a number even on empty tables. On STRICT tables the editor excludes NUMERIC, requires matching literal types and checks that INTEGER defaults fit a signed 64-bit integer. New names cannot hide implicit row identifiers. Use manual SQL for operations outside this subset, including drops, type or constraint changes, generated columns, keys, CHECK, REFERENCES and expression defaults.

**Review dependencies before applying.** The preview lists indexes, inbound and outbound foreign keys and possible view and trigger dependencies, including views of views. SQL text matches are approximate. SQLite may reject a rename at execution time. Before commit, the editor asks SQLite to compile queries against matched views and statements that would activate matched triggers. It never executes those queries or fires the triggers. A compilation error rolls back the change. Renames with possible virtual-table module references are blocked. Review implicit dependencies such as `SELECT *`, `NATURAL JOIN` and positional inserts. A statement can still compile with different semantics. Saved searches, profile settings and external application code are outside SQLite's schema and are not rewritten.

**Preview protection.** The preview uses a read transaction and `EXPLAIN`. Up to five pending schema edits per session expire after 15 minutes. Both POSTs require CSRF protection. The single-use token binds the change to the current login, canonical file, table and operation. Execution ignores submitted SQL. After acquiring a write lock with `BEGIN IMMEDIATE`, the editor compares the file identity, SQLite version, schema version and schema definitions, then validates and regenerates the SQL. A change anywhere in the schema requires a fresh preview. Ordinary row changes do not invalidate it. A failed confirmed attempt also requires a new preview.

## Import, export and restore

Use **SQL** for backups that must retain SQLite storage classes. The encoder runs inside SQLite so 64-bit integers do not pass through PHP floating-point conversion. NULL, empty TEXT, embedded NULs, BLOBs and REAL values are encoded separately. Database dumps preserve generated-column definitions (not generated values), indexes, views, triggers, accessible implicit rowids and AUTOINCREMENT high-water marks. Triggers are created after data loading. A read transaction gives each export a consistent snapshot; rows stream through PDO instead of the buffered display adapter.

Exports include the selected objects only. Include referenced tables for a self-contained backup. Virtual-table SQL dumps are explicitly refused; CSV export remains available for their visible rows. Database-level settings such as `user_version` are not included. If all implicit rowid names are shadowed, their unaddressable rowids cannot be preserved. Query-result SQL creates a standalone, untyped `query_result` table, not INSERT statements targeting an inferred original table.

SQL restore accepts up to **20 MB / 100,000 schema and data statements**. Unzip first. Dumps from this release contain no transaction commands or PRAGMAs; external dumps containing those commands must be adapted before using this restore workflow. The dedicated restore temporarily disables foreign-key actions on its connection (so a DROP cannot cascade into unselected tables), checks all foreign keys before commit, and re-enables enforcement in `finally`. Any error rolls back schema and data changes. The regular SQL editor's PRAGMA restrictions are unchanged. Back up before restoring; this operation deliberately permits replacing current data.

CSV/TSV use standard doubled-quote escaping, preserving literal backslashes. They cannot distinguish NULL from empty TEXT and are not lossless binary/type backups. Spreadsheet conversion can also change numbers; use SQL when precision matters. Mapped import treats source values as text or explicit JSON NULL, with an optional empty-to-NULL switch. Omitted fields retain defaults on insert and current values on update; generated columns cannot be mapped. SQLite update requires exactly one matching row and a non-NULL match key. Upsert requires every declared PRIMARY KEY column, with non-NULL values; another unique constraint violation is rejected rather than replacing a different row. Import previews and query-export tokens cannot be reused against another SQLite file.

ZIP needs the PHP `zip` extension (`ZipArchive`). Spreadsheet conversion uses the existing browser/CDN integration and is not an offline server-side feature. Downloads rerun the query at download time; they are not snapshots of an earlier browser page.

Diagnostics need directory-creation permission in `MS_SQLITE_ROOT`. The runner creates its own random, mode-0700 directory and mode-0600 database file, never opens the active database, and cleans up in both `finally` and a shutdown fallback. It does not exercise MySQL-only features or claim to automate the separate manual browser checklist.

## Remaining parity work

This is the first usable SQLite backend, not full feature parity.

| Area | SQLite behavior in this release |
| --- | --- |
| Visual table creation | Guided column cards, constraints, SQL preview and explicit confirmation (see above). |
| Visual table editing | Rename a table or column, or append a column. Use SQL for other changes and standalone indexes or constraints. |
| Virtual-table SQL backups and external dump dialects | Native ordinary-table dumps/restores are supported; virtual-table SQL backups and arbitrary external PRAGMA/transaction wrappers remain unsupported. |
| Visual query builder and schema diagram | Hidden; table filters/aggregates and SQL command remain available. |
| Dedicated view/trigger editors | Hidden; definitions are inspected in Structure and can be managed using SQL. |
| Column statistics/duplicate analysis, temporal shortcut filters, REGEXP and MySQL full-text filters | Hidden/guarded; normal comparisons and text search work. SQLite FTS and date semantics need dedicated UI support. |
| Soft delete, repair recipes and batch cloning | Disabled/hidden; ordinary delete removes the row. Single-row cloning works. |
| Server users/grants, processes, server variables, routines and scheduled events | MySQL-only, hidden and guarded. SQLite has no corresponding server facilities. |
| Multiple attached databases and database-file creation/deletion | Intentionally unavailable through this first backend. |

On PHP 7.4, empty SELECT column names are obtained without executing the query twice; empty DML RETURNING results may use generic column headers. Non-finite REAL primary keys and integer keys outside the PHP platform integer range require deliberate SQL operations.

Very large SQL results are buffered before the display cap is applied, matching the existing MySQL path; **downloads stream**, but display-result streaming is future work. SQLite features such as generated columns, STRICT tables or RETURNING require a sufficiently recent system SQLite library even when PHP itself is supported.

## Validation

```sh
php -l index.php
php tests/database_backends.php sqlite
php tests/sqlite_tools.php
php tests/sqlite_create_table.php
php tests/sqlite_alter_table.php
python3 tests/http_sqlite.py

# Dedicated disposable test server: requires CREATE/DROP DATABASE privileges.
MS_TEST_HOST=127.0.0.1 MS_TEST_PORT=3306 MS_TEST_USER=root \
  MS_TEST_PASSWORD='test-server-password' php tests/database_backends.php mysql
```

The MySQL runner creates and removes a randomly named `ms_backend_test_*` database and runs the existing embedded diagnostic suite, which creates its own randomly named disposable database. It never selects a user database. The SQLite runner uses a private temporary directory; the HTTP runner copies the single production file into a temporary web root and tests login, browsing, CRUD, SQL, CSRF and unsupported-route guards.

The GitHub Actions matrix runs PHP 7.4, 8.3, 8.4 and 8.5 against MySQL 8.0 and MariaDB 10.11, plus SQLite and the HTTP flow on every job. The tools suite covers storage-class/64-bit round trips, schema objects, generated fields, FK-safe atomic restore, per-row trigger rollback, transaction-level import failure, token isolation and disposable diagnostics. HTTP tests cover the format × ZIP × filter × scope export matrix, mapped imports, rejected-row downloads, restore confirmation/rollback and grid/SQL-editor Explain. The creation suite covers preview isolation, typed defaults, identifier escaping, ordered/composite keys, constraints, STRICT version gates, invalid expressions and single-use file-scoped confirmations. HTTP checks cover form rendering, CSRF, truncated/nested input, preview/confirmation, retained input, escaping, column order and blocked legacy MySQL DDL routes. The ALTER suite covers version gates, object restrictions, literal defaults, dependency preservation and rollback, concurrent DDL and data writes, SQL quoting, file replacement and confirmation scope. HTTP checks exercise the three forms, exact SQL, CSRF, stale tokens, login changes and redirects. Runtime deprecations fail the CLI regression runs; the HTTP flow checks for PHP diagnostics with `E_ALL` enabled. See [PHP compatibility](PHP_COMPATIBILITY.md) for the v1.20.1 changes and additional checks.

### Locally verified runtime matrix (20 October 2026)

| PHP | SQLite 3.45.1 | MySQL 8.0.46 | MariaDB 10.11.14 |
| --- | --- | --- | --- |
| 7.4.3 | 67 backend checks + 37 HTTP checks passed | 10 runner checks, including all 42 embedded diagnostics, passed | 10 runner checks, including all 42 embedded diagnostics, passed |
| 8.3.6 | 67 backend checks + 37 HTTP checks passed | 10 runner checks, including all 42 embedded diagnostics, passed | 10 runner checks, including all 42 embedded diagnostics, passed |

The MySQL 8 run also identified six failures in the unchanged v1.19.2 embedded diagnostics. The baseline was reproduced separately. Quoting its reserved `empty` alias and comparing repair keys solely through their canonical binary representation resolves them on MySQL 8 while preserving the MariaDB results.
