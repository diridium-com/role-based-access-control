---
paths:
  - "server/**"
  - "shared/**"
  - "package/**"
---
# Server rules

## Authorization
- `RbacAuthorizationController` is registered through `<controllerClasses>` in `plugin.xml`.
- A refusal for a missing permission throws `MirthApiException` with the reason phrase "Missing permission: <name>". It's a RuntimeException, so MirthServlet doesn't catch it, and the client's error dialog shows the reason.
- `getMyPermissions` answers the role's stored grants. For an admin it answers every core and extension permission, matching the server-side bypass.
- The permissions the admin role must keep are the core ones. Don't also require extension permissions: that made the role uneditable.
- An operation that only an admin may call goes in `ADMIN_ONLY_OPERATIONS`, so the audit records the refusal as a FAILURE. Register it under View Roles or Manage Roles too, so it's never an unknown operation.

## Cache and deleted users
- Permissions are cached per user. Every REST call that writes must invalidate the cache.
- The engine has no user-delete hook. `DeletedUserCleanup` holds an approved `removeUser` as pending and removes the user's role row on the next request, once the engine no longer has the user.
- The startup sweep (`deleteOrphanUserRoles`) covers users deleted while rbac wasn't loaded.

## Role export and import
- `RoleTransferFormat` reads strictly: an unknown element, attribute or format version refuses the whole file, a DOCTYPE is refused, and XStream is never used.
- `RoleImportPlanner` never writes to the database. `RoleImportWriter` runs the picked rows inside the one transaction of `RbacRepository.importRoles`.
- The file reader compares role names exactly. Names that differ in the file can still be one name in the database. `RoleImportPlanner` catches a match with an existing role. `RoleImportWriter`'s lookup inside the transaction catches two such roles in one file, and a role created since the preview.
