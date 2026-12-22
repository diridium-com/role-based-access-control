# RBAC Plugin for OIE (Open Integration Engine)

Role-based access control for OIE/Mirth Connect 4.7.0 (1.1.4 is the last release for 4.6.0). Roles carry permissions and channel restrictions. It replaces the engine's always-allow `DefaultAuthorizationController`.

One rule per line. The reasons and measurements are in `docs/design-notes.md`. Rules for one part of the code load from `.claude/rules/` (`server.md`, `client.md`, `database.md`).

## Structure
```
server/    authorization controller, servlet, repository, migrator, export and import, UserRoles (for other plugins)
shared/    REST interface, Role and import models, NameCharacters (name rules the server and the Swing editor share)
client/    Swing: settings panel, role editor, export and import dialogs, SecureAuthorizationController
webadmin/  web administrator UI: web/ (source and unit tests), e2e/ (browser tests against a mocked engine)
package/   plugin.xml, sqlmap.xml, assembly.xml
e2e/       run.py: the zip on the released engine, six database setups, CI job `e2e`
scripts/   install-engine-jars.sh
docs/      design-notes.md, role-export-format.md, store.md
```

## Build
- On a fresh machine or a wiped `~/.m2`, first run `./scripts/install-engine-jars.sh`. It downloads the OIE release for the POM's `mc.version` and checks it against `oie.dist.sha256`; change the two together.
- Then run `mvn clean install`. The release workflow uses `mvn package`, which also works on a fresh repository.
- The first build needs network access: it downloads Node.js v24.22.3 and runs `npm ci`, then builds `webadmin/web/plugin.js` (gitignored) and runs the web unit tests.
- Output: `package/target/rbac-1.4.0.zip`.
- `MIGRATIONS.md` says how to change the schema, and `RELEASING.md` how to release.

## Who is allowed
- Admin access comes from the role flag `is_admin`, never from a user id. Several users can be admins, and they bypass every permission check.
- User 1 is special only in `AdminRoleSeeder`: at every start it gets the admin role back if it has no role. On a fresh install every existing user gets the admin role.
- A user with no role is denied everything except the calls open to every signed-in user (below) and their own account, password and preferences (`isSelfUserOperation`).
- A role with `restricted` set and no channel rows sees no channel. It never means every channel.
- The client fails closed: if permissions can't be loaded, every task is denied.
- An unknown operation is allowed for any user with a role, and logged as a warning. Refusing it would break plugin calls whose permission rbac doesn't know.
- Open to every signed-in user: `getStatus`, `getServerId`, `getMyPermissions`, `getExtensionTaskPermissions` and web plugin discovery. Never add `getServerSettings`: it exposes the SMTP credentials.
- `DEGRADABLE_OPERATIONS` lists engine reads that return less when refused. rbac answers `false` for them, not a 403, or limited users couldn't sign in.
- Recheck that list for every new engine version. `DegradableOperationsTest` fails when the engine's set changes.
- Extension operations are keyed `<plugin name>#<operation>`, never by the bare operation name. A map keyed by the bare name never matches, so the call goes unchecked.
- rbac enforces the permission-gated operations of every installed extension, not only its own.
- The server reads the engine's permission labels (the permission declared on each servlet operation) and keeps no operation list of its own. The one exception is the five user preference calls, which need `manageUsers` for another user's preferences.
- A label on an extension servlet is enforced only when a role can be granted its permission. Otherwise the operation stays unknown.
- Opening the channel, filter and transformer editors needs View Channels. Saving, validating and destination tasks need Manage Channels.
- `PluginSettingsGuard`: without the admin role, plugin settings can be read or written only under a plugin's exact name, and rbac's own settings not at all.

## Admin safety
- The admin role can't be deleted, and the last admin whose user still exists can't lose it (`AdminRoleGuard`) or be deleted (`RbacAuthorizationController`).
- `RoleService` and `UserRoles` hold `AdminRoleGuard.ROLE_CHANGES` from the last-admin check through the write. New code that changes a role must too, or two demotions at once can leave no admin.
- The OIDC Authentication plugin's (gibson9583/oie-oidc-auth) direct repository calls and user deletes don't take that lock, and it covers one engine only.
- `manageExtensions` is as powerful as admin: its holder can disable rbac, and the next restart allows everything. Both role editors warn about it.
- Manage Roles is not a security boundary: its holder can give their own account the admin role. Both role editors warn about it.
- Role export, role import and Orphaned Permissions are admin-only. The controller refuses everyone else, and the service checks again.
- Orphaned Permissions never lists or removes an engine permission, and lists nothing until the plugins' permissions are registered.
- The admin role is never exported, and an import never changes it.
- An imported restricted role with no channel found here comes in restricted to no channel, never to every channel.
- An import is applied only if its result would be the same as the preview showed (the plan token). Otherwise it answers 409.

## Ways rbac can become allow-all without anyone noticing
- An engine upgrade: `mirthVersion` matches exactly, so a plugin not rebuilt for the new version isn't loaded.
- Someone with `manageExtensions` disabling rbac.
- Either takes effect at the next restart with only a log line. After any engine upgrade, check that the RBAC tab and the gating work.

## Limits that live in the engine
- Channel restrictions reach only as far as the engine's own redaction. Several engine calls don't redact, and the plugin can't fix that. Examples are in the design notes, under 2026-12-22.
- If rbac can't hide a Swing link but the server refuses its action, leave the link as it is. Don't hide it by reflection.

## Names
- Every role, permission, channel, user or plugin name in a server log line goes through `NameCharacters.forLog`. In a new line, put its placeholder in quotes (`'{}'`): `LogNameEscapingTest` checks only quoted ones.
- A new role name or permission with a control, line-separator or bidirectional control character, or one XML can't carry, is refused. Existing ones are left alone.
- A new description may hold tabs and line breaks, but no other control character and nothing XML can't carry.
- Grants are stored by the permission's display name, because the engine gives it no id.
- A grant no plugin registers is kept when the role is saved, dropped when an import overwrites the role, and listed in Orphaned Permissions. It's logged the first time one of the role's users is refused for any missing permission, once per role and permission until a restart.

## Data
- The four tables are `rbac_role`, `rbac_role_permission`, `rbac_role_channel` and `rbac_user_role`, at schema version 4.
- Deleting a channel removes its restriction rows and leaves the role restricted, so access never widens. `RbacChannelPlugin` does it at the delete and `DeletedChannelSweep` at startup.
- Classes sent between client and server must be whitelisted with XStream on both sides (`allowTypes`). Without it every call that returns one fails. `ModelTypesAllowedTest` in each module enforces it.

## For other plugins
- `com.diridium.rbac.UserRoles` is the supported way for another plugin to set a user's role. It takes role names, never ids.
- `UserRolesContractTest` pins its public methods. A new public method is a deliberate choice.
- The repository methods version 1.0.3 of the OIDC plugin calls directly are deprecated but must keep working until a release announces in its notes that support for them has ended. `ReflectionCallerContractTest` pins them.
