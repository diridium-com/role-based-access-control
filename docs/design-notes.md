<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (c) 2026 Diridium Technologies Inc. -->

# Design notes

Why parts of this repository are shaped the way they are. Dated; later entries are added below, earlier ones are not rewritten.

## 2026-10-26: the end-to-end suite on a real engine

`e2e/run.py` installs the plugin zip into the released OIE engine through the engine's own installer, the way an administrator does, and drives it over the engine's REST API as real signed-in users. CI runs it on every database the engine supports (Derby, PostgreSQL, MySQL, SQL Server with the jTDS and the Microsoft driver, Oracle), on Java 17 and on Java 21, the Java the OIE 4.7.0 installers bundle. Nothing is mocked. Each scenario gets a new database and a freshly unpacked engine.

**fresh** covers the first install and every feature:

- the schema steps, the four tables, `schema_version` 2, and the seeded Administrator role, which every user that exists at install time is assigned to;
- creating, reading, updating and deleting roles, including a name with characters outside Latin-1 (creating a role on Oracle is what failed in 1.1.2);
- the admin floor: the last admin can't lose the role, be moved, or be deleted, and the admin role can't be deleted, lose a permission, or be limited to channels;
- what each role can and can't do, with the exact `Missing permission: ...` reason: no role, read-only, limited to some channels, View Roles, Manage Roles, a second admin user, and users without Manage Users, who see only themselves and can change only their own password;
- Data Pruner, an extension bundled with the engine and gated by its own grants, so extension operations are checked for an extension other than rbac itself;
- a permission change applying on the user's next request, the startup sweep of a deleted user's assignment, and a restart that keeps everything and runs no schema step.

**upgrade-X** starts from each published release in `e2e/upgrade-sources.txt`. Releases built for OIE 4.6.0 start on 4.6.0, and the engine is upgraded under them before the new zip goes in, which is the path their users take.

**uninstall** removes the plugin, checks its tables are gone, and reinstalls it.

### Checks shaped by measured behavior

- **Channel restrictions** are applied by the engine, and in three different ways: lists are filtered, single-channel calls are refused, and bulk changes silently skip the channels the user may not touch. The checks follow each: a list holds only the allowed channels, a refused call is a 403, and a bulk remove is judged by what the admin sees afterwards.
- **While the engine runs a release built for another engine**, as in the middle of an engine upgrade, it doesn't load rbac and falls back to allowing everything. The same happens after an uninstall. Both are recorded as a NOTE, not a failure: they are the engine's behavior, not rbac's. After any engine upgrade, check that the RBAC tab and its gating are active.
- **A reinstall seeds the admin role again for every existing user**, because the tables it finds are empty, as on a first install. The uninstall scenario checks for that.
- **1.1.2 on Oracle** fails to create its admin role (issue #10), so every user, admin included, is refused. Nothing can be set up on it, so its upgrade scenario on Oracle checks that the new release recovers: it creates the admin role and assigns every existing user to it.

The channel the tests create is the engine's own no-op test channel (`e2e/fixtures/channel.xml`, from OpenIntegrationEngine/engine at v4.7.0), under a new id and name. It is never deployed.

### Not covered

- The Swing Administrator's gating of buttons and menus. The `browser` job covers the web Administrator, against a mocked API.
- The engine endpoints that don't filter by channel, such as bulk statistics and alerts. rbac can't restrict those, since the engine applies channel restrictions itself.
- What happens after a failed schema migration; the unit tests cover it.
- Table checks on Derby: it runs inside the engine, so those checks are a NOTE there, and the REST checks still run.

## 2026-10-28: SQL Server text columns become NVARCHAR (schema step v3)

SQL Server's `VARCHAR` holds only the characters of the column's code page; anything else is saved as `?`. rbac's SQL Server tables used `VARCHAR`, so on the default collation a role named `e2e Rôle ünïcödé 角色` read back as `e2e Rôle ünïcödé ??`, and a second role with that name got HTTP 500 from the unique constraint instead of 409 (issue #34). The other databases' `VARCHAR` already holds Unicode.

The create script now uses `NVARCHAR`, as the engine's own SQL Server schema does, and schema step v3 converts existing installs: `rbac_role.name`, `rbac_role.description` and `rbac_role_permission.permission`. The engine handles its own columns differently: a fresh install is `NVARCHAR` throughout, but no migration step converts older columns, so `ALERT.NAME`, created `VARCHAR(255)` by its 3.0 step, stays that way on an upgraded database. rbac converts because its tables are small and the step is tested on the upgrade paths users take. Names already saved with `?` can't be recovered.

A column can't change type under a unique constraint, so v3 drops the constraint, alters the column and adds it back. The one on `rbac_role.name` had a name SQL Server generated; v3 looks it up and adds it back as `uq_rbac_role_name`. Each statement checks before it acts, so a run that stopped halfway finishes on the next startup. On the other databases v3 does nothing.

The end-to-end suite expects `schema_version` 3. On SQL Server every upgrade scenario runs v3 and nothing else, and every upgrade checks that a role name with characters outside Latin-1 reads back intact and that a second role with it is refused.

## 2026-10-30: role export and import on the server

Superseded in part before release: export and import became admin-only, and names are compared exactly. See 2026-10-31 below.

Roles can be exported to a file and imported on the same engine or another one (issue #39). The format, and what an import does with a file, are in [role-export-format.md](role-export-format.md).

The work is on the server, behind two new permissions, Export Roles and Import Roles. The Administrators only upload, preview and confirm. That puts the permission checks where they can't be skipped, makes the import one transaction, and lets channel matching see every channel on the engine, not only the ones the importing user can see. An operation declares one permission, so the second each one needs is checked in the servlet: export also needs View Roles, because the file shows every role in it, and import also needs Manage Roles, so it can't write anything its user couldn't write by hand.

The format declares its version, and reading it is strict: a file with an element, attribute or version this rbac doesn't know is refused whole, with the reason. The alternative, reading what it can, is how a newer file loses a field without anyone noticing. The parser refuses any DOCTYPE, so external entities and entity expansion never come into it, and XStream isn't used, so nothing in a file can name a Java type.

An import is previewed, then applied with the roles the user picked and the token the preview returned. The apply plans the file again and is refused (409) if the token differs, so it writes exactly what the user saw. One thing no preview can see: two new names the database treats as one, such as "Café" and "Cafe" under MySQL's default collation, which ignores accents. The file's own check ignores case only, so before inserting each new role the apply asks the database, inside the transaction, whether the name is taken, and stops with the reason if it is. The admin role is never exported and never changed by an import. A restricted role whose channels are all missing on this engine is skipped rather than written with an empty channel list, which rbac reads as every channel.

### Not covered

- A database failure partway through an import, except on MySQL. There the end-to-end check of two names that differ only by an accent inserts the first role, stops at the second, and neither is left. On the other databases the rollback is tested with a mocked session.
- The Swing and web Administrators' buttons for export and import come in a separate change.

## 2026-10-31: export and import are for the admin role only

Before 1.3.0 shipped, the Export Roles and Import Roles permissions above were taken out again. Only a user holding the admin role can export or import now. Importing roles was admin-level power with or without its own permission: a user with Manage Roles can already give their own account any role. An export by a user restricted to some channels would also have named channels that user can't see, and the admin role sees every channel. Starting narrow is the safe direction: a grantable permission can be added later without changing anyone's roles, while taking one away after release would change what existing roles can do.

The operations are still registered, export under View Roles and import under Manage Roles, because rbac allows any operation it has no permission for. rbac's authorization check refuses them to any user without the admin role, with "Exporting roles needs the admin role." or "Importing roles needs the admin role.", before the permission lookup. Refusing there rather than in the servlet matters for the audit: a refusal in the servlet comes after the check has already recorded the call as authorized, so the event log would show a success. The servlet checks again for a caller that doesn't go through rbac's check.

The file reader now compares role names exactly. Postgres, Derby and Oracle hold "Lab" and "LAB" as two roles, and refusing names that were equal ignoring case meant an export holding both could not be imported anywhere. Where the database holds two of the file's names as one, the import still says so: the preview refuses the file when two of them are one existing role, and the apply refuses two new ones the database treats as one name.

A preview row for an overwrite now lists the permissions and channels it adds and removes, and whether the description changes, so the user sees what an overwrite does before picking it. A change between every channel and some channels is a note instead, since every channel has no list to compare. The import's audit event now records each written role's permissions and channels: the file is kept out of the engine's audit of the call, so without them the event named the roles and not what they were given.

## 2026-11-01: channels matched by name, the engine's backup, role names, and plugin settings

**A channel matched only by name is used only when the import matches channels by name.** A file from another engine names its channels by that engine's ids. Until now an import fell back, silently, to a channel here with the same name. A channel with the same name isn't necessarily the same channel, and restricting a role to the wrong one shows its users the wrong messages. Matching by name is now a choice, off unless chosen, and the preview lists every match by name either way, so the importer sees what it would use. One setting rather than a choice per channel: where channels match only by name, as between test and production engines built by hand, a channel with the same name is meant to be the same one, and the list in the preview is there for the exceptions. A choice per channel can be added later without changing the setting.

**rbac's roles are not in the engine's backup.** Measured on OIE 4.7.0: the engine's backup (`GET /api/server/configuration`) holds rbac's `schema_version` and nothing else of rbac's, and restoring it leaves rbac's roles as they were. Putting the roles in it was considered and dropped:

- The backup doesn't carry the engine's users either, so moving to a new engine is manual work already, and importing a roles file is one more step in it.
- A restore onto the same engine loses nothing, since rbac's roles live in its own tables.
- The engine's Backup and Restore permissions can be given to roles without the admin role, which would be a second way to read and replace every role, beside an import only the admin role may use.
- It can be added later without changing anything that exists. A restore that deletes roles, once shipped, could not be taken back as easily.

The steps for a move are in [role-export-format.md](role-export-format.md#moving-roles-to-a-new-engine).

**Role names are compared exactly as typed.** To rbac, "Lab" and "LAB" are two names. MySQL and SQL Server compare names ignoring case by default, so there only one of them can exist: the end-to-end suite measured the second refused (409) on MySQL and with both SQL Server drivers, and kept on Derby, PostgreSQL and Oracle. Making rbac ignore case on every database was considered and dropped. The import says what to do when a file holds a pair the database can't hold.

**The engine's plugin-settings calls.** `GET` and `PUT /api/extensions/{name}/properties` are checked under the name exactly as the URL spells it, and the engine reads and writes the settings with `WHERE CATEGORY = <name>`. On MySQL, which compares that ignoring case, a user whose role had only View Channels read Data Pruner's settings as "data pruner", past the View Settings permission rbac holds for "Data Pruner", and wiped them with one save. Measured on OIE 4.7.0 with MySQL 8.4; on Derby the same requests reached nothing. rbac now refuses those two calls, to anyone without the admin role, for a name that isn't exactly an installed plugin's or connector's. rbac never registered a permission for its own settings, so they were open to any role; they are for the admin role only now.

### Accepted

- A database failure partway through an import is undone by the database: the import is one transaction, never committed after a failure. The end-to-end suite shows it on MySQL only. Making an import fail on purpose on the other databases would need a test switch in the shipped plugin.
- From the code, not measured: when two admins change roles at the same moment, the one whose import loses the race gets HTTP 500 rather than "preview again", and nothing is half-written.

### Tests added

- An import of a file exported on Derby (`e2e/fixtures/roles-from-derby.xml`, made by `e2e/make_derby_roles_fixture.py`), on every database: its channels are listed as matches by name and not used until the import matches channels by name, then its roles come in with this engine's channel ids. "e2e Derby Lab" and "e2e Derby LAB" are both written on Derby, PostgreSQL and Oracle, and refused with the reason on MySQL and SQL Server, where the rest goes in without one of them.
- After each upgrade, the old release's restricted role is exported, deleted and imported back with its channel.
- The plugin-settings calls as a read-only user: rbac's own settings, and Data Pruner's and rbac's under other cases and with a trailing space.

## 2026-11-02: Export Roles and Import Roles in both Administrators

Users holding the admin role get Export Roles and Import Roles on the Role-Based Access Control settings tab, in the desktop and the web Administrator, with the same dialogs and wording. Export picks the roles and saves the server's file as is. Import previews the file, lets the user pick roles, and has two tick boxes: "Apply channel restrictions from the file" and, under it, "Also match channels by name when the id isn't found". Changing either previews again, and a row keeps the user's tick when it is still the same role with the same action. A failed import shows the server's message and previews again.

**Who sees the buttons.** There is no permission for them, so a client has to know whether the signed-in user holds the admin role, and the permission list can't tell (an admin's list looks like a user granted everything). Measured on OIE 4.7.0: rbac's `GET /users/{id}/role` for the user's own id answers the role with its `isAdmin` flag for the admin and for a View Roles user, and 403 for a user without View Roles, who can't be an admin and can't open the tab. So each Administrator asks it once with the permissions, only for a user holding View Roles. The gating sits in the authorization controllers, not in the panel: the Swing frame runs the controller again whenever it shows a panel's tasks, so a panel hiding its own buttons would be undone.

**Why the Swing controller registers rbac's classes itself.** The Swing Administrator builds rbac's authorization controller and loads its permissions before it constructs the rbac plugin, which is where rbac's classes are allowed through the client's XStream serializer. The admin lookup is the first call there that returns one of rbac's classes. Measured on OIE 4.7.0 before the fix: the lookup's `Role` was refused, and the refusal stayed for the session, so the RBAC tab's own role list failed with `ForbiddenClassException` for every user and the buttons stayed hidden. The same run against main's build opened the tab cleanly. So `RbacClientPlugin.allowModelTypes()` runs in the controller before the lookup as well as in the plugin's constructor; adding the same pattern twice is harmless.

**The file is plain XML.** The Swing Administrator writes it as UTF-8 itself. The engine's own export helper encrypts the file when the engine's export encryption is on, which would make it unreadable on another engine.

**What the web client receives.** The engine's JSON turns a list of one into a bare object or string, an empty list into `null`, and the format version into a number. `normalizeImportResult` in `rbac-api.js` is the only place that knows; its tests use the answers a real engine gave.

### Tests

- Unit tests for the gating, the wording and the default ticks on both sides, and the web parsing against captured answers. Playwright, against the web client CI pins, covers who sees the buttons, export, the preview, the two tick boxes, picks, a failed import and a refused file.
- On a real OIE 4.7.0 engine: the Swing Administrator driven in-process under xvfb (it needs a Java with JavaFX), and the web Administrator through Web Support 1.2.1 in headless Chromium, as the admin and as a View Roles user. As the admin, both exported, imported the Derby roles file with matching by name, showed the refusal when a role was created behind the preview, and imported after the fresh preview, keeping the ticks; the server then held the new roles with this engine's channel ids. The View Roles user saw neither button.

### Not covered

- The Swing Administrator is not driven in CI. Its check runs on the VM before a release. The class-registration order above is covered only by that check.

## 2026-11-03: the export and import dialogs as a roles table with detail tables

The first import preview (2026-11-02) was one table with a Details cell that joined everything with semicolons, and a New row showed nothing about the role. A first redesign put each role's permission and channel lists inside cells of a wider table. The owner's review of both on a demo engine settled the shape: people read tables one fact per row and column, to scan and sort, and they carry channel ids between engines, so the ids have to be visible. Both dialogs are now a roles table on top and, for the selected role, two detail tables below.

**The roles table holds the decision.** One row per role in the file: the Import tick, the action, the description now and after, the permission and channel counts ("6 → 7", "40 → 30", "every"), and the notes. The decision an administrator makes is per role, so the pick and the size of each change sit together at the top, and the evidence sits under it; the engine's own screens (a channel on top, its connectors below) read the same way.

**The detail tables hold one fact per row.** Permissions: Permission | Now | After | Note. Channels: Channel | Id here | Now | After | Found | Name in file | Id in file, one row per channel, the file's channels and the role's channels here joined by id. Nothing is marked as added or removed; Now and After say it. Every column sorts. The Found column says how a file channel was matched: by id; by id but renamed here (a channel keeps its id across a rename, and the file's name sits in its own column, which is how a rename is told from a different channel); by name only, and whether that match is used (the match-by-name tick box); or not found. (A row for a channel the role had here that no longer existed, "(no longer exists)", was part of this pass and went in the fifth, once the server deleted such rows itself; see below.)

**The server sends both sides, not a diff.** `RoleImportRow` carries the role here now (`existsHere`, `descriptionNow`, `permissionsNow`, `channelsNow`) and the role as the import would leave it (`descriptionAfter`, `permissionsAfter`, `channelsAfter`), each channel as a `RoleImportChannel` (`id`, `name`, `fileId`, `fileName`, `match`, `used`). The added and removed lists of the first version went: they said the same thing in a form that confused, and a client can derive any diff from the two sides.

**The export dialog is the same shape**, so the exporter sees what the file will hold: roles with counts on top, the selected role's permissions and channels (with ids) below. The line saying channel restrictions are included, and can be left out on import, is a highlighted note, because a plain line is not read.

**The notes are written on the server, in full sentences, for a reader on either engine.** A third review found the first notes confusing because the subject matter is: "here" meant nothing to someone reading on the other engine, "it" had no clear referent, "the file" was really the import, and "channel(s)" saved a plural at the reader's expense. Every note now names "this engine", "the import" and "this role", with real plurals, and is composed once on the server (`RoleImportRow.reason`) so both Administrators and the REST answer say the same thing. The column headers follow the same vocabulary ("Currently", "After import", "Id on this engine", "Name in import"), with a one-line legend under each detail table, and the Match column names every case, including one the import does not name ("not in the import"); a "deleted on this engine" value existed until the fifth pass removed the state behind it.

**A role none of whose channels exist here is offered, not skipped.** The first server version skipped it, because rbac stores "every channel" as an empty list and writing the role as it stands widens it. The review's point: that is the reader's decision, made per role. The row was offered with `noChannelFound`, unticked by default, with a note saying the role would see every channel until an administrator set its channels. That lasted a day: the restricted flag (next paragraph) lets such a role come in restricted to no channel instead, ticked like any new role, which is what ships. The only skipped row is the admin role's name. While restrictions are not applied, the channels table is replaced by a line saying so, because a table of channels the import does not touch read as information and wasn't.

**A role is restricted or not, and a restricted role may have no channel (schema version 4).** Before, rbac had one representation for two states: no restriction rows meant "every channel", so a role whose channels had all been deleted looked like an unrestricted one, and a sweep of dead rows could never be safe. The owner found the symptom on the demo engine: a restriction to a deleted channel exported with no name and read as "not on this engine". The fix is the explicit flag, which the export format already carried; the migration sets it for every role that had rows, so nothing changes meaning, and a role sent by an older caller with channels and no flag is stored restricted. With the flag, a restriction to a channel the engine no longer has can be deleted the moment the channel goes: the engine calls rbac's `ChannelPlugin` inside its own channel delete (the hook simple-channel-history also uses), and a startup sweep covers channels deleted while rbac wasn't loaded. Either way the role stays restricted, so nothing ever widens, and rbac's tables hold no stale restriction; the owner's test for the design was that an export and import on the same engine must show every role unchanged, which it now does. The "Deleted channels" block the role editors used to show, with its Purge boxes, went with the stale rows; the import can bring in a role none of whose channels exist as "restricted to no channel", ticked, instead of offering it as a role that would see everything; and the role editors can say "no channels" as a state rather than a prompt. Measured on the six databases: the migration from every published release and the none state; the startup sweep on the five external databases, since a stale row can't be planted in Derby's embedded database.

**A deleted user's assignment goes on the next request, because the engine has no user-delete hook.** The engine tells no plugin when it deletes a user, but it asks rbac to authorize the `removeUser` call first, so rbac knows a delete is about to happen and never that it did. `DeletedUserCleanup` holds the approved target as pending and, on the next authorization request from anyone, asks the engine whether the user still exists; gone, the assignment row is deleted and one line logged. The row is never removed before the delete, because the engine can still refuse it (deleting yourself, a database error), and that would strip a role from a user who is still there. A user still there after a minute is forgotten, and the startup sweep stays the backstop for users deleted while rbac wasn't loaded. Both Administrators refresh the user list right after a delete, so in practice the row is gone within a second. Measured: the role answer and the log line on the six databases, the row itself by SQL on the five external ones.

**Not built: picking channels one by one on import.** The import's decisions are which roles, whether to apply the restrictions, and whether to trust matches by name; finer choices belong to the role editor, one click away after the import. Decided 2026-11-03; to be revisited if someone asks.

### Tests

- Server: the planner's tests cover each way a channel is found, the rename, a channel id with no name in a now list, the empty now fields of a new role, the file id of a match by name, and that a skipped row still describes the file's content. Client and web: a test per row builder and count with the agreed strings. Playwright: the roles table, selecting a row, the detail rows for a renamed channel, a by-name channel before and after ticking the box, a not-found channel, the every-channel line, header sorting, the export callout and tables. e2e on the six databases: the now and after fields of an overwrite and of a new role, channels not applied, a not-found channel, the admin row, a channel renamed after the export, and a file from another engine with and without matching by name.

### Not covered

- The Swing tables' layout and sorting are checked by driving the real Administrator on the VM (screenshots in the plans folder), not by a unit test.

## 2026-11-05: two things the role editors do that look wrong in the code

**A save keeps channel ids the editor never listed.** The engine answers the channel list (`getChannelIdsAndNames`) redacted by the calling user's own channel restriction, so a Manage Roles holder who is restricted to some channels edits a role while seeing only those. Before this fix a save sent the ticked ids and nothing else, so an unrelated edit (a description change, say) would have dropped every restriction to a channel the editor couldn't see. Both editors now send the ticked ids plus every stored id their list doesn't contain (`RoleChannelSelection` in the desktop Administrator, `editorChannelIds` in the web one). A channel the editor can't see can therefore not be unticked by that editor, which is the right limit: it was never shown. Found by the review before 1.3.0; measured in the engine's `ChannelServlet`, which runs `redactChannels` on that call.

**The admin role shows every permission ticked, while its stored list is the core set.** The seeder writes only the core permissions for the admin role, and holders of the role bypass every check whatever the list says, so `getMyPermissions` answers every core and extension permission for them. The editor used to show the stored list, which read as the admin role lacking the plugins' permissions (issue #28). It now shows the whole catalog ticked for that role, with a line saying the admin role has every permission, including those of plugins installed later, and a save still re-sends the stored list (`RolePermissionDisplay`, `editorPermissions`). The stored list is left alone on purpose: access comes from the role's admin flag, not the list, and the retention floor the server enforces on the admin role is the core set (requiring the extension permissions too once made the role uneditable).

## 2026-11-06: two fixes from the 1.3.0 review

**The schema version is recorded after the v4 backfill, never before it.** The migrator used to realign the stored version to 4 as soon as it found the `restricted` column with an older stored version, and then re-run the backfill. If that backfill failed, the next start saw stored 4 equal to detected 4 and never ran it again, and a role with channel rows but `restricted` still false would see every channel, since the authorization controller decides by the flag. Now the stored version is left alone while the backfill is pending (a missing or unparsable stored version over a v4 schema counts as pending too, and the backfill is idempotent), and 4 is written once, at the end of a run that finished. `RbacMigratorTest` has the failing-backfill case.

**The deleted-channel sweep treats an empty channel list as unreadable.** The engine's `ChannelController.getChannels(null)` never throws: its cache catches a failed database read, logs it, and answers from whatever it holds, which at startup can be nothing. The sweep took an empty list as "every channel is gone" and would have deleted every restriction row, which no restart repairs. It now skips with a warning when the list is empty while rows exist. A list with some channels missing after a partial cache fill is not caught: the cache drops only the items whose own read failed, the sweep then removes those channels' rows, and the roles stay restricted. Accepted, because telling that apart from a real deletion would need the engine's revision list, which the sweep has no clean way to read.

## 2026-11-07: expected build warnings

`mvn package` prints four warnings that are not problems, so nobody has to re-investigate them. Two come from the package module: `JAR will be empty - no content was marked for inclusion!` (the module's packaging is `jar` so the assembly and signing plugins have a phase to run in, and its own jar holds nothing) and the assembly plugin's `Parameter 'finalName' is read-only, must not be used in configuration` (the zip's name is set through that parameter anyway, and the plugin honours it). Two come from Maven's dependency resolution: `1 problem was encountered while building the effective model for org.javassist:javassist:jar:3.18.1-GA` and the same for 3.19.0-GA, transitive test dependencies whose published POMs are malformed. The test run itself is quiet since 2026-11-07: `server/src/test/resources/simplelogger.properties` keeps the Reflections library's per-scan INFO lines out of the output (the tests log through slf4j-simple, not log4j).

## 2026-11-07: the engine's JSON turns some role names into numbers, booleans or null

Measured on OIE 4.7.0 with rbac 1.3.0 on Derby (roles created over REST, then `GET /roles` and an import preview with `Accept: application/json`): the engine's XML-to-JSON writer converts a string that looks like a number or a keyword into that JSON type. A role named `1.0` arrives as the number `1.0`, `1e3` as `1000.0`, `true` as `true`, `null` as `null` and `12345678901234567890` as an integer; `007` stays a string. Descriptions get the same treatment. The web Administrator reads roles and previews as JSON, so such a role shows as `1000` or an empty name there, and an Apply from the web role editor would send the converted text back as the role's name. The Swing Administrator reads XML and is not affected, and an import always re-reads the file on the server, so a preview can only display the name wrong, never write it wrong. Not fixed in the web module: role names like these are not in use anywhere we know of, and the fix is to read roles as XML in the web module, which is a wider change than a note. `webadmin/web/rbac-api.js` says so beside its normalizers.

## 2026-11-17: permission labels on extension servlet operations

The engine's `OperationUtil.getOperationNamesForPermission`, which rbac uses for the core API, scans only the `com.mirth.connect.client.core.api.servlets` package. An extension's servlet operations, the built-in connectors' test and lookup calls among them, arrive as `<PLUGIN_POINT>#<operation>`, and their `@MirthOperation` permission never reached rbac. Plugins have a second path, `getExtensionPermissions`, built for permissions a plugin invents. No connector uses it.

rbac now reads those labels when its controller is built (`RegisteredOperationLabels`). It takes the servlet interfaces each enabled extension registers with the engine, the `apiProvider` entries of type `SERVLET_INTERFACE` that the engine's web server serves. It does not scan packages, so a connector or plugin outside the engine's packages is covered the same way, and rbac keeps no list of operations of its own.

**The labels sit in their own map.** The extension-operation map's values are the catalog of extension permissions the role editors show, so a connector labelled `manageChannels` would otherwise appear there as a plugin's permission.

**A registered extension permission comes before a label for the same operation.** A plugin that registers its own permission keeps the behaviour it has today.

**A label is enforced only when a role can be granted its permission**, a core permission or one an extension registers. A label naming anything else would refuse the operation to everyone but admins, with nothing to tick in the role editors, so that operation stays as it was: allowed, with a warning in the log.

The runtime name depends on each interface's `PLUGIN_POINT` constant, the name the engine's servlets pass to `MirthServlet`. That is a convention, not part of the registration. An interface without the constant is skipped, and an extension whose servlet passes some other name misses the lookup and is allowed as before. Both would go away if the engine handed each extension's labels to the authorization controller itself.

## 2026-11-21: another user's preferences need Manage Users

The engine's user preference operations (`getUserPreferences`, `getUserPreference`, `setUserPreferences`, `setUserPreference` and `userNotificationAcknowledged`) declare no permission in OIE 4.7.0. rbac allowed them as unknown operations, so any role could read and change any user's preferences, the admin's included (issue #55). rbac now requires `manageUsers` for another user's, the permission that guards their user record, and allows every user their own through the same check that lets a user edit their own account and password.

These are the only engine operations rbac gives a permission itself, an exception to the 2026-11-17 entry. The engine can't declare one on them yet without refusing users their own preferences, because it asks the authorization controller even for a user's own (measured on OIE 4.7.0). The entries go in with `putIfAbsent`, so a permission the engine declares later wins, and once it does they can go. The own-preferences check stays as long as the engine asks about a user's own.

The entries are added after the check that reports the operation map as DEGRADED, so an engine scan that found nothing is still reported.

### Tests

Unit tests: another user's preferences refused without `manageUsers` and allowed with it, a user's own allowed for any role, and the DEGRADED report on a scan that found nothing. The e2e suite's `user_preferences` check, on the released engine: a read-only role reads, writes and reads back its own preference, is refused another user's with "Missing permission: manageUsers", the refused write changes nothing, and a role holding `manageUsers` reads another user's.

## 2026-11-22: View Channels roles and the channel editor

rbac decides which buttons and links each Administrator shows from two task maps, one for the Swing Administrator and one for the web Administrator, which name the permission each button needs. Both maps required Manage Channels to open the channel editor and its filter, transformer and response transformer editors. So a role with only View Channels couldn't read a channel's filters or transformers (rbac issue #54). Yet the engine sends that role every channel in full, filter and transformer scripts included, and rbac lets it export a channel.

Opening those editors now needs View Channels in both maps. Saving, validating, adding or removing destinations and importing a connector still need Manage Channels, and the server refuses to save a channel for a role without Manage Channels. A role with Manage Channels but not View Channels sees no channels at all: on OIE 4.7.0 the engine returns an empty list to its `GET /channels` and HTTP 204 when it asks for one channel.

On OIE 4.7.0 with Web Support 1.3.0, a role with View Channels and no Manage Channels opens the channel editor and the filter and transformer editors in both Administrators and can't save. The Swing channel editor has no read-only mode. The user can type in it, Save Changes never appears, and leaving the editor discards the typed changes without a prompt. The web Administrator hides Save Changes in the channel editor, and Add New Rule, Import Filter and Save Channel in the filter editor. When the user leaves with changes, the web Administrator tells them they have no permission to save and that the changes will be discarded. In the web filter editor, a role without View Code Templates also gets the warning "Could not load user code-template libraries; showing built-ins only". The Read-Only preset in the role editors includes View Code Templates, so roles built from it don't get the warning.

The Swing Administrator shows some links that rbac can't hide, because the engine shows them without consulting rbac: Debug Channel and Deploy Channel in the channel editor, and the links in the filter and transformer editors, such as Add New Rule, Import Filter and Validate Filter. The server refuses a deploy from a role without `deployUndeployChannels` with HTTP 403 "Missing permission: deployUndeployChannels". Before this change, a View Channels role could already open the Swing channel editor by double-clicking a channel, because the engine doesn't consult rbac for the double-click either.

### Tests

A unit test checks that a View Channels role may open the four editors and may not save, validate, add or delete a destination, import a connector, or create or delete a channel. The read-only browser test, which drives the web Administrator against a mocked engine, now expects the Edit Channel button. The checks against a real engine described above ran by hand for this change and are not part of CI.

## 2026-11-23: grants no plugin registers

A role stores a plugin's permission by its display name, because the engine's `ExtensionPermission` has no id. When a plugin renames a permission in a new version, or is removed, the role keeps the old name (rbac issue #64). Measured on OIE 4.7.0: after the Server Log plugin was uninstalled, a role still held "View Server Log". rbac's permission list, which both role editors show, no longer included it, and nothing about it was logged at startup. The role editors keep such a grant when the role is saved, without showing it, so it comes back into use if the plugin is installed again.

rbac logs such a grant the first time one of the role's users is refused for a missing permission, once per role and permission until the engine restarts: "RBAC: role 'Lab' holds the permission 'Use Perm Test', which no installed plugin registers. If a plugin renamed it, grant the role the new name." rbac does the check when a user is refused, because the engine registers the plugins' permissions only after every plugin's `start()` has run (`DefaultExtensionController.startPlugins`), so a check when rbac starts would see none of them. A refusal while the engine is still starting, before the plugins have registered their permissions, can log a false warning for a permission a plugin does register.

### Tests

Unit tests: a refused user whose role holds an unregistered permission gets the line once; a role holding two gets a line for each; two roles holding the same one each get a line; a line break in the names is written as `\n`; there is no line for a role whose permissions are all registered, for a user with no role, or on an allowed call. An e2e check gives a role a made-up permission; its user is refused twice, and the line appears once.

## 2026-11-24: control characters in role names, permissions and descriptions

The engine writes log messages as they are (its pattern is `%m%n`), and rbac logged role, permission, channel, user and plugin names as written, so a name with a line break could add a fake line to mirth.log. Measured on OIE 4.7.0: a role's name held a line break and a fake log line. Deleting one of its users made rbac's log line about removing that user's role assignment print the fake text on its own line. Anyone who can save a role (the admin role, or a role with Manage Roles) could create such a name over REST.

A bidirectional control character changes how a log line reads. Measured on OIE 4.7.0: a role name ending in a right-to-left override (U+202E) and "nimda yb detaerc" made the same log line end in "created by admin" in a browser and in the Administrator's Server Log.

A character XML can't carry also breaks the role list. One role holding a permission with a bell character (U+0007) made the role list answer HTTP 500 to the web Administrator and to the Swing Administrator, whose RBAC tab showed an error and no roles. An export of all roles was refused with HTTP 400. A bell in a role's description did the same. Deleting the role over REST fixed the role list in both Administrators and the export, and also removed the role from its users. XML can carry a line break: an exported role with a line break in its name, imported back, showed no change in the import preview (measured).

rbac writes control characters, line separators and bidirectional control characters in names as `\n`, `\t` or `\u202E` in its log lines. It refuses a new or renamed role name, or a permission newly added to a role, that contains one of these characters or a character XML can't carry, with "A role name or permission can't contain control characters or line breaks." An import that would create a role with such a name is refused with the same text. A new or changed description is refused if it has a control character other than a tab or a line break, or a character XML can't carry: "A role description can't contain control characters other than tabs and line breaks." A description may run over several lines, and rbac doesn't log descriptions. A role's existing name, permissions and description are left alone, so a role that already has a line break in its name keeps working and can still be saved.

At startup rbac logs each role whose name, description or permission holds a character XML can't carry, with its id. Such a role shows up only in the log, since the role list itself fails. The README gives the REST call that deletes it and says to assign its users the recreated role.

rbac didn't copy the engine's rule for channel and alert names (letters, digits, hyphen, underscore and whitespace). The engine checks that rule only in the Swing client (measured: its REST API stored a channel name with a slash and one with a line break). The rule's whitespace class (`\s`) also includes line breaks. The engine's rule would also refuse a role named "Lab (read-only)" or "Équipe Lab", and permission names that plugins register, such as Data Pruner's "Start / Stop".

### Tests

- Unit tests: the escaping and the character tests, the startup line, the refusals on create, rename, added permissions and changed descriptions, updates that keep an existing name, permission or description, the import refusing a new role with such a name but not an existing one, and an operation name's line break written as `\n` in a real log line.
- `LogNameEscapingTest` reads the server sources and fails for a log line that quotes a placeholder (`'{}'`) without calling `NameCharacters.forLog`.
- The e2e suite creates, over REST, a role with a line break in its name, one with a right-to-left override in its name, one with a C1 control character (U+0080 to U+009F) in a permission, and one with a bell character in its description. All four are refused.
- An OIE 4.7.0 engine on a 1.3.0 build without this change, holding roles with line breaks and with bell characters in a permission and in a description, was upgraded to this build. The startup line named the two roles with bell characters, and the README's delete brought the role list and export back.
- Not tested: how the Swing and web role editors show the refusals.

## 2026-11-24: the role editors check names before saving

These were measured on OIE 4.7.0, with the server already refusing control characters in a new role name or description. A role renamed in the Swing Administrator to a name with a tab in it (a pasted name can carry one) made the RBAC tab show the engine's general error dialog, "An unexpected error has occurred", with a stack trace that starts "400 Bad Request". rbac's message was not in it, because the Swing client shows the HTTP status line and rbac sends the message in the response body. A bell character in the description never reached rbac: the Swing client failed to convert the role for sending ("Character reference "&#x7" is an invalid XML character") and showed the same error dialog. The web Administrator showed rbac's message in an error dialog. In both Administrators the editor closed on Apply, and the edits were lost.

Both editors check a new or changed name or description with the server's rule before saving. They show the server's message in a Validation Error dialog, as they do for an empty name, and keep the editor open. A name or description the role already has is not checked, as on the server. The Swing editor calls `NameCharacters` in the shared module, the server's own rule. The web editor has the same rule in `rbac-core.js`, and a Java test and a web test both read `webadmin/web/name-character-cases.txt`, so the two give the same answers.

### Tests

- The case file has 25 strings and the two messages. Both tests also check that a name or description the role already has is not refused.
- The CI browser tests (`role-editor.spec.js`) check the web editor: a tab in a new name and a bell in a changed description each show the message, the editor stays open, and nothing is sent. The Swing editor's check has no CI test; it was checked only by driving the Swing Administrator on OIE 4.7.0.
- Both editors were driven on OIE 4.7.0: a tab in the name and a bell in the description each show the message, the editor stays open, and the role is unchanged.

## 2026-11-25: the Orphaned Permissions dialog

A role keeps a plugin's permission after the plugin renames it or is removed, and such a grant does nothing (see the 2026-11-23 entry, "grants no plugin registers"). An admin can list and remove them with the Orphaned Permissions task in the RBAC tab, in both Administrators. The dialog only removes grants; granting a renamed permission's new name stays in the role editor.

The engine's own permissions are never listed or removed. rbac reads them from the engine's `Permissions` class, and if that read fails it lists nothing rather than every grant. The engine registers the plugins' permissions after every plugin has started, and rbac lists nothing before that. To know whether they are registered, rbac checks for its own View Roles permission. Removal checks each grant again on the server and deletes the picked ones in one transaction.

A disabled plugin registers no permissions, so its grants are listed too. Measured on OIE 4.7.0: with Data Pruner disabled, the engine still listed it among the installed plugins and reported it disabled, and its three permissions left rbac's list. The dialog names the disabled plugins above the table. It has no column naming each grant's plugin: rbac doesn't remember which plugin registered a permission, so every row would say "unknown".

The list and removal are admin-only, like role export and import.

### Tests

- Unit tests: only grants neither the engine nor a plugin registers are listed; nothing is listed when the engine's permissions can't be read or the plugins' aren't registered yet; a removal takes only requested grants that are still orphaned and audits each role; anyone without the admin role is refused; the dialog's singular and plural texts; the admin-only task in both task maps.
- Browser tests: who sees the task, the list with the disabled plugins, Remove Selected and Remove All with their confirmations, and an empty list.
- The e2e suite: a made-up grant is listed and no registered permission is, a View Roles and Manage Roles holder who is not the admin is refused both calls, and a removal takes the made-up grant and leaves the engine permission.
- Both dialogs, driven on OIE 4.7.0 with a role still holding "Use Perm Test", the permission of a throwaway test plugin that doesn't ship, after the plugin's version 2 renamed it: both listed it, and the web dialog removed a made-up grant while that role kept its engine permissions.

## 2026-11-29: UserRoles, for plugins that set a user's role

Two sign-in plugins give users a role from their directory or identity provider groups: OIDC Authentication (gibson9583/oie-oidc-auth), and the LDAP plugin, which isn't released yet. Both call rbac's repository by reflection. Those calls bypass rbac's last-admin check, cache refresh and audit event, so each plugin repeats the check and the refresh itself. `com.diridium.rbac.UserRoles` is the supported way. Plugins still call it by reflection, so they need no build or install dependency on rbac.

Roles are given by name. Role ids differ between engines, for example after a role export and import, and both plugins are configured with names. The database's name lookup ignores case on MySQL and SQL Server, so `UserRoles` checks the role it finds against the name and answers the same on every database.

`assign` returns a code for each expected outcome. An unexpected failure, such as the database being down, throws. Both plugins catch every exception around their reflection calls (read in the code of OIDC 1.0.3 and of the LDAP plugin), so the caller can log the cause.

There is no method to take a role away. Neither plugin's code does that today. A method is easy to add later, but once a plugin relies on one, removing it means a deprecation. The contract test pins the exact set of public methods so that each new one is a deliberate choice.

Role changes on one engine now run one at a time. A lock around the last-admin check and the write was considered and rejected on 2026-06-12, when only people changed roles in the Administrator, with a note to revisit if roles were ever changed programmatically. Sign-in plugins change roles programmatically, at every sign-in. A restart doesn't repair a race there either. rbac restores the admin role at startup only to a user 1 left with no role, and a plugin moves users to another role. The lock covers `UserRoles.assign` and the Administrators' Assign Role and Remove Role. Engines sharing one database aren't covered.

The audit event names the plugin as the caller gives it. rbac doesn't check that name: any plugin in the engine can write rbac's tables directly.

OIDC's direct calls keep working. Going by its code, if they stopped working, OIDC 1.0.3 would log a warning in mirth.log at each sign-in and leave the user's role as it was, until a new OIDC release. They are deprecated, and a later release, named in the release notes, ends support for them.

### Tests

- Unit tests: each code `assign` returns, a name differing only in case where the database ignores case, the last admin kept, a database failure thrown with nothing recorded, the audit event and the one user's cache refresh.
- A race test starts two demotions of the last two admins at the same moment: once with both through `UserRoles`, once with one through `UserRoles` and one through the Administrator's Assign Role. It checks that one admin is left. With the lock removed, both demotions went through in both cases and no admin was left. With only the Administrator path's lock removed, the second case failed.
- A contract test pins the class name, its exact public methods, their signatures and the codes, looked up the way plugins look them up.
- The e2e suite calls `UserRoles` from a channel deploy script on OIE 4.7.0, by reflection and with no signed-in user, as a sign-in plugin does. Before writing it, a probe showed a deploy script can reach rbac's classes through `Class.forName`. Not measured: whether that is the class loader a plugin's own classes see. The LDAP plugin's switch to `UserRoles` will test that.

## 2026-11-30: fixes from the 1.4.0 release review

**The web Administrator writes a carriage return as `&#13;`.** XML parsing turns a raw carriage return into a line feed. Measured on OIE 4.7.0: a description sent with a raw one was stored with a line feed, and one sent as `&#13;` was stored as sent. The engine's own XML writer, which the Swing Administrator uses, escapes it as `&#xd;`, so Swing already kept it. A web save that sent it raw changed the value. For a role stored with a carriage return in its name, the server then saw a changed name with a line break, which 1.4.0 refuses, so the role couldn't be saved from the web.

**Both role editors save the stored name and description when the field wasn't edited.** A text field can't show a line break. The Swing field shows it as a space (`RoleEditorSavedTextTest` pins this), and the web field leaves it out. Saving what the field showed would rename such a role, even when only its permissions changed. Both editors trim an edited field the way Java's `String.trim()` does, so the same typing saves the same name from either; the server stores what it is sent.

**An import follows the description rule a REST save follows.** A role the import would create, or whose description it would change, can't bring in a control character other than a tab or a line break, or a character XML can't carry. A description a role already has is left alone, as for names.

**`UserRoles.assign` throws `IllegalArgumentException` for a user id the engine doesn't have.** Writing the assignment would leave a row for a user who doesn't exist, and a user the engine created later with that id would get the role until the startup sweep removed the row. A wrong id is the caller's mistake, so `assign` throws, and its five return codes stay as they are.

**A user delete isn't part of the role-change lock.** The engine deletes the user itself, after rbac's last-admin check allows it. The README, the `UserRoles` Javadoc and the `AdminRoleGuard` comment say so.

**`forLog` writes a backslash as `\\`.** Without it, a role whose name contains a backslash followed by `n` logged the same as one whose name contains a line break.

**The Swing Administrator shows rbac's message when the server refuses a role or assignment change.** The engine's general error dialog leaves that message out (measured on OIE 4.7.0, 2026-11-24). Refusals such as removing the last admin's role now use the error reporting of Export Roles and Import Roles, which shows the server's message.

**The web Administrator retries a failed admin lookup, as Swing does.** At most once every 15 seconds, when an admin-only task is checked. Without the retry, a failed lookup at sign-in hid Export Roles, Import Roles and Orphaned Permissions until the page was reloaded.

**An import's detail table can show a channel as "(no longer exists)".** The row is for a channel id that a role has and the engine doesn't (since rbac PR #53). The channel-delete hook and the startup sweep remove a deleted channel's restrictions from rbac's tables, so only a REST caller storing an unknown id leaves such a row, and only until the next start.

**The e2e suite checks that rbac read the extensions' permission labels at startup.** When it builds its authorization controller, rbac reads the permissions extensions declare on their servlet interfaces. On OIE 4.7.0 it reads 11 labels, but the engine's connector operations declare no permission, so the e2e checks see those operations allowed as unknown. Unit tests cover enforcing a label. The suite checks that the startup log line reports more than zero labels and that no extension's labels failed to read.

### Tests

- Unit tests for each fix in this entry: the carriage return on the wire, the editors' saved values and Java's trim, the import's description rule, the unknown user, the backslash, the web retry of the admin lookup, and the RBAC settings tab's admin-only tasks.
- A race test for Remove Role, beside the existing `twoSignInsDemotingTheLastTwoAdmins_leaveOneAdmin` and `aSignInAndTheAdministratorsAssignRole_runOneAtATimeToo`.
- Browser tests: a description with a line break kept when only the name is edited, and the roles list read again after an orphaned permission is removed.
- The e2e suite: the startup line above, the two preference calls it didn't check (writing all of a user's preferences at once, and acknowledging the login notification) for a user's own account and another user's, and on Derby no uninstall check of the schema version, which the suite can't read from the embedded database.

## 2026-12-01: fixes from the second 1.4.0 review

**Correction to the 2026-11-30 entry: the web role editor never lost a line break in the middle of a value.** The web editor saves the value in its state, which is the stored value until the field is edited; the text input only displays it. The browser test that entry lists passed with the old code (measured). What the web change did: an unedited value is no longer trimmed, so its leading and trailing spaces and line breaks are kept, and an edited one is trimmed as Java's `String.trim()` does. The browser test now uses a description ending in a line break, which the old code dropped. That entry also says typing the same text in either editor saves the same name. That isn't true for a value with a line break: after an edit, the Swing field has turned the line break into a space, and the web field has dropped it.

**The web editor counts a field edited back to its first shown text as unedited, as Swing does.** A text input drops line breaks, so the web also compares the field with the stored value without them. A user who edits such a name and then types back exactly what the field showed saves the stored name, line break included.

**The "(no longer exists)" row needs one more condition than the 2026-11-30 entry gives:** the import names that channel id too. A channel id the role has and the import doesn't name shows its id, found "not in the import".

**REST Assign Role answers 404 for a user id the engine doesn't have,** with the message "No engine user has the id N.", as `UserRoles.assign` refuses one. A row for such an id would give the role to a user the engine created later with that id.

**Import refusal messages show the role name through `forLog`, so a backslash shows doubled.** When the import refuses a name for a control character, the escaping is what makes that character visible in the message. The doubled backslash keeps a name containing the two characters `\n` distinct from one containing a line break.

**The web import previews again only after a 400 or 409, as Swing does.** A 403 or a lost connection would fail the preview too and show the same error twice. The web Orphaned Permissions dialog can't be closed during a removal, as Swing's can't.

**Swing: Import Roles and the export download are guarded against a second press too, and the Orphaned Permissions dialog always clears its guards.** One flag covers any export or import call in flight. If anything goes wrong after the dialog's server call returns, it now runs its failure path, which clears the guards, so an exception can't leave the dialog stuck open or the task unresponsive until the Administrator restarts.

**The release gate fails closed if GitHub's answer isn't a number,** and its refusal says to re-run the job once the Build run on main passes, as RELEASING.md now does.

### Tests

- `LogNameEscapingTest` matches each quoted placeholder to its argument by position, and `SqlStatementIdCoverageTest` reads the statement ids from the sources.
- Unit tests for the label-read failure, the REST 404, the import's admin-role skip, the web retry rule, the web's edited-back field, and the Swing permission-load guard.
- Browser tests: a 403 on apply sends no second preview, Close is off while a removal runs, and the line-break test as above.
- The e2e suite: `UserRoles.assign` with a user id the engine doesn't have throws `IllegalArgumentException`, and the REST call answers 404 and stores nothing. The `UserRoles` check stops before its channel script if another admin couldn't be moved off the admin role. The suite writes the number of labels read in a note.

### Not covered

- rbac's CI has no Swing UI tests. The Swing changes of both 1.4.0 reviews are covered by unit tests only where they don't need a window (the saved-text rule, the refusal messages, the permission-load guard). The dialog and task guards, and the Swing role editor's comparison with the text its fields showed when it opened, were clicked through on OIE 4.7.0, not tested in CI.

## 2026-12-22: engine limits, operation checks, grants and tests

### Engine calls that don't apply channel restrictions

rbac limits a role to channels only through the engine's own redaction (`redactChannel*` and `ChannelAuthorizer`). `isUserAuthorized` and `checkTask` aren't told which channel a call is about. Where the engine doesn't redact, a restricted user who holds the call's permission reaches beyond their channels, and the plugin can't fix it. Examples:

- `updateChannel` authorizes the channel id in the path but saves the channel in the body.
- `getAllStatistics` answers the statistics of every channel.
- `getChannelGroups` lists each group's member channels.
- `getServerConfiguration` holds every channel and alert in full, for a role with the backup permission.
- Creating, reading, changing, enabling and deleting alerts doesn't check channels. Only the channel lists that the alert editor loads are redacted.

### Swing controls rbac can't gate

- `ChannelPanel.canViewChannelGroups` is read once, when the engine builds the channel panel at sign-in, and rbac's controller has loaded by then. Checked in the 4.7.0 Administrator: it was false for a role without `viewChannelGroups` and true for the same role with it. A permission changed later reaches it at the next sign-in.
- The Configuration Map tab keeps its Add and Remove buttons and editable cells for a user who may only view it. Save stays hidden, because the engine asks `checkTask` again in `setVisibleTasks` (`Frame.java:1665` in 4.7.0), and the server refuses the write. The engine has no hook for controls inside a settings panel, so hiding them would need reflection into each panel's private fields, for every tab and every engine version.
- Debug Channel and Deploy Channel sit at task-pane positions 16 and 17, outside every range the engine passes to `setVisibleTasks`. The filter and transformer editors add their links without a task name.

### Operations every signed-in user may call

- rbac's own `getMyPermissions` and `getExtensionTaskPermissions` arrive through an extension servlet, so they are allowed by their full name, `Role-Based Access Control#...`.
- Web plugin discovery (`getWebPluginPaths`, `getWebPluginResource`, under the engine's name and under `Web Support#...`) is allowed too. A user with no role never gets that far in the web Administrator: its first call after sign-in, `getCurrentUser`, is refused. No other Web Support operation is exempt.
- `getAllUsers` and `getUser` are not on that list. They are in `DEGRADABLE_OPERATIONS`.
- `getServerSettings` was on it once and exposed the SMTP credentials. It now needs the permission to view server settings.

### Extension operations

- The engine wraps a call to an extension's servlet in `ExtensionOperation`, whose name starts with the plugin's name. A map keyed by the bare operation name never matched, so rbac's own management calls went unchecked.
- `DEGRADABLE_OPERATIONS` holds engine calls only. A plugin's own read that expects to return less when refused gets a 403 instead.
- The operations of a plugin that registers with no extension name are stored under the bare operation name. That never matches the name the engine sends, so they are allowed as unknown.
- When two plugins register the same permission name, the later one owns it in the role editors' headers, both plugins' operations need it, and a warning names both.

### Orphaned grants and imports

- An import that overwrites a role drops its orphaned grants, because the importer keeps only permissions the engine offers. Saving the role in an editor keeps them.
- Every database has `UNIQUE (role_id, permission)`. On MySQL 8.4 and SQL Server 2022 it also keeps a role from holding two names that differ only in case (measured), so removing a grant by name removes one grant.

### While rbac is disabled but the engine hasn't restarted

The server still refuses calls and the Administrator shows every button. rbac can't be enabled again from its own tab: enable the extension and restart.

### Class names

- `UnlistableRoles` logs the roles whose name, description or permission holds a character XML can't carry. `UNSAFE_CHARACTERS` and `UNSAFE_DESCRIPTION` are the two refusal messages.
- `ReflectionCallerContractTest` pins the repository methods OIDC 1.0.3 calls. It also pins `RbacAuthorizationController.invalidateCache(Integer)`, which other plugins call directly.

### Tests

- `RawJdbcTest`: only `RbacMigrator` names a JDBC type or calls `getConnection()`.
- `ModelTypesAllowedTest`, one in the server module and one in the client module: both sides whitelist rbac's model classes. These read the source, so they check that the call is there and passes the package wildcard, not that it works. `RoleSerializationTest` checks that such a wildcard covers the classes.
- `DegradableOperationsTest`: the engine's public servlet methods marked `@DontCheckAuthorized` are the same names we reviewed for `DEGRADABLE_OPERATIONS`. It compares names, so it misses a new overload of a known name, and it can't tell whether a method returns less when refused.
