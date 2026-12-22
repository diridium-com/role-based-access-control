---
paths:
  - "client/**"
  - "webadmin/**"
  - "shared/**/NameCharacters.java"
---
# Client rules (Swing and web)

## The authorization controller
- `SecureAuthorizationController` stays in the package `com.mirth.connect.plugins.auth.client`. The engine's factory looks for that exact class name.
- `RbacClientPlugin` installs the controller by reflection into the factory's static field, so it's in place early whatever the factory does.
- `stop()` clears that field, if it still holds our controller. Left in place, our controller would deny everything after a sign-in, in the same JVM, to a server without rbac.
- `checkTask(taskGroup, taskName)` maps a task to a permission. `Frame.setVisibleTasks()` calls it to show or hide each button.
- That map is kept by hand in `SecureAuthorizationController`, `task-permission-map.js` and `task-permission-map.json`. Change all three together, and recheck them against the engine's `@MirthOperation` permissions for every new engine version.
- `initialize()` loads the permissions through `getMyPermissions()`. If that fails, every task is denied, and `checkTask()` tries again at most once every 15 seconds.
- `RbacClientPlugin.allowModelTypes()` also runs in `loadPermissions`, before the admin lookup. The engine loads permissions before it constructs the plugin, and a `Role` read before the whitelist stays refused for the session.
- `VIEW_SETTINGS` is left unmapped on purpose, so Settings always shows. The tabs have their own permissions, except the engine's Administrator tab, which holds only the user's own preferences.

## Admin-only tasks
- Export Roles, Import Roles and Orphaned Permissions are admin-only tasks, not permissions. Gate them in the controller, not the panel: `setVisibleTasks` asks again whenever it shows tasks.
- If the admin lookup fails, the answer is "not admin", and the next check of an admin-only task retries at most once every 15 seconds.
- The web twins are `ADMIN_ONLY_TASKS` in `task-permission-map.js` and `adminOnlyTasks` in `task-permission-map.json`. Change them together with the Swing side.

## Role editors
- Both editors check a new or changed name or description before saving, show the server's own message, and stay open. Swing calls `NameCharacters.editorRefusal`; the web has `editorRefusal` in `rbac-core.js`.
- `webadmin/web/name-character-cases.txt` feeds the Java test and the web test, which keeps the two rules the same. Add new cases there.
- A role's grants that no plugin registers are kept on save and not shown (`orphanPermissions` in Swing, `orphanPermissionsOf` in the web).
- For the admin role, only the description is editable. A save sends its stored permissions again. The server allows a rename, so find the role by its flag, never by its name.

## Export and import files
- Write the export as plain UTF-8, never through `Frame.exportFile`, which encrypts the file when export encryption is on.
- `RoleImportFile` refuses a file over 5 MB, or not in UTF-8, before anything is sent.
- The import dialog's wording and default ticks live in `RoleImportText`, the export dialog's wording in `RoleExportText`. The web twin of both is `role-transfer-core.js`. Change them together.

## Debugging
- DEBUG and INFO lines may not show on the client. Use `JOptionPane.showMessageDialog()` for a quick look, and remove it once the behavior is confirmed.
