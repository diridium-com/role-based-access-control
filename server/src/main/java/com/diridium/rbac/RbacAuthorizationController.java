// SPDX-FileCopyrightText: Copyright 2025-2026 Diridium Technologies Inc.
// SPDX-License-Identifier: MPL-2.0

package com.diridium.rbac;

import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.ws.rs.core.Response;

import com.mirth.connect.client.core.ControllerException;
import com.mirth.connect.client.core.Operation;
import com.mirth.connect.client.core.api.MirthApiException;
import com.mirth.connect.client.core.api.util.OperationUtil;
import com.mirth.connect.model.ExtensionPermission;
import com.mirth.connect.model.ServerEvent;
import com.mirth.connect.server.controllers.AuthorizationController;
import com.mirth.connect.server.controllers.ChannelAuthorizer;
import com.mirth.connect.server.controllers.ControllerFactory;
import com.mirth.connect.server.controllers.ExtensionController;

public class RbacAuthorizationController extends AuthorizationController {

    private static final Logger log = LoggerFactory.getLogger(RbacAuthorizationController.class);

    // Operations required by the UI during login/setup - allowed for all authenticated users.
    //
    // getMyPermissions / getExtensionTaskPermissions are served by RBAC's OWN extension
    // servlet, so at runtime the engine delivers them as the composite "<pluginName>#<op>"
    // name (ExtensionOperation.getName()). The composite entries below are what actually
    // match at runtime and let a no-role user bootstrap the client UI; the bare entries
    // never match at runtime but are kept so the whitelist unit test can assert them
    // without constructing an ExtensionOperation.
    //
    // getAllUsers/getUser and getServerSettings were deliberately REMOVED from this list:
    //   - getServerSettings leaks plaintext SMTP credentials; it is gated on
    //     SERVER_SETTINGS_VIEW by the engine and is not on any login/setup path, so it now
    //     falls through to the core permission map and is correctly denied without that grant.
    //   - getAllUsers/getUser are @DontCheckAuthorized in the engine and self-degrade when
    //     the controller reports "not authorized"; whitelisting them defeated that and exposed
    //     every user's record. They are handled via DEGRADABLE_OPERATIONS instead.
    private static final Set<String> INFRASTRUCTURE_OPERATIONS = new HashSet<>(Arrays.asList(
            "getMyPermissions",            // bare; inert at runtime, kept for the whitelist test
            "getExtensionTaskPermissions", // bare; inert at runtime, kept for the whitelist test
            RbacServletInterface.PLUGIN_NAME + "#getMyPermissions",            // composite; real match
            RbacServletInterface.PLUGIN_NAME + "#getExtensionTaskPermissions", // composite; real match
            // Authenticated clients must discover and load RBAC even without
            // an assigned role. Only these read-only web assets are exempt;
            // Web Support's validation/serialization operations are not.
            "getWebPluginPaths",                 // native engine servlet
            "getWebPluginResource",              // native engine servlet
            "Web Support#getWebPluginPaths",     // Web Support extension servlet
            "Web Support#getWebPluginResource",  // Web Support extension servlet
            "getStatus",                   // Server status checks
            "getServerId"                  // Server identification
    ));

    // rbac's own operations that only the admin role may call (role export and import, and the
    // orphaned-permissions list and removal), by composite name, with the reason a refusal gives.
    // They are registered under View Roles and Manage Roles so they are never unknown, and refused
    // here for anyone else, so the audit records the refusal.
    private static final Map<String, String> ADMIN_ONLY_OPERATIONS = Map.of(
            RbacServletInterface.PLUGIN_NAME + "#exportRoles", RoleTransferService.EXPORT_NEEDS_ADMIN,
            RbacServletInterface.PLUGIN_NAME + "#importRoles", RoleTransferService.IMPORT_NEEDS_ADMIN,
            RbacServletInterface.PLUGIN_NAME + "#getUnregisteredGrants", UnregisteredGrantService.LIST_NEEDS_ADMIN,
            RbacServletInterface.PLUGIN_NAME + "#removeUnregisteredGrants", UnregisteredGrantService.REMOVE_NEEDS_ADMIN);

    // Core engine read operations annotated @DontCheckAuthorized: the engine servlet calls
    // isUserAuthorized() itself and, when it returns false, degrades gracefully (empty list,
    // null, or self-only) instead of erroring. RBAC's normal denial path THROWS a 403 to
    // deliver a custom "Missing permission" reason, which for these ops would defeat the
    // engine's designed degradation and hard-fail partially-permissioned users (and break
    // limited-user login, which fetches getAllUsers). For these ops only, the denial path
    // returns false so the engine performs its own degradation.
    //
    // DRIFT HAZARD: this list is hand-maintained against the engine's @DontCheckAuthorized
    // read methods and must be re-verified on every engine bump. Adding an op that is NOT
    // @DontCheckAuthorized would be safe (it is only reached on the denial path) but pointless;
    // more importantly, every op here must genuinely self-degrade in its servlet.
    private static final Set<String> DEGRADABLE_OPERATIONS = new HashSet<>(Arrays.asList(
            "getChannels",            // ChannelServlet -> empty list
            "getChannel",             // ChannelServlet -> null
            "getConnectorNames",      // ChannelServlet -> empty
            "getMetaDataColumns",     // ChannelServlet -> empty
            "getChannelIdsAndNames",  // ChannelServlet -> empty map
            "getChannelPortsInUse",   // ChannelServlet -> empty
            "getChannelSummary",      // ChannelServlet -> empty
            "getAllUsers",            // UserServlet -> current user only
            "getUser",                // UserServlet -> self-only
            "getCodeTemplateSummary"  // CodeTemplateServlet -> empty
    ));

    // Operations a user can always perform against their own user record,
    // even without manageUsers. The forced password change on first login
    // (or after admin reset) calls updateUserPassword, which would otherwise
    // lock out any user whose role lacks manageUsers.
    private static final Set<String> SELF_USER_OPERATIONS = new HashSet<>(Arrays.asList(
            "updateUser",
            "updateUserPassword"
    ));

    // The engine's user-preference operations. They declare no permission, so
    // unmapped they fell into allow-unknown and any role could read and write any
    // user's preferences, the admin's included. Another user's preferences now
    // need manageUsers, like their user record. A user's own stay open to every
    // role through isSelfUserOperation, and need to: the engine asks this
    // controller even for a user's own preferences (measured on OIE 4.7.0).
    //
    // These are the only engine operations rbac gives a permission itself; the
    // engine labels the rest. Once the engine declares a permission on them,
    // their operation-map entries can go. The own-preferences check stays as
    // long as the engine asks about a user's own.
    static final Set<String> USER_PREFERENCE_OPERATIONS = Set.of(
            "getUserPreferences",
            "getUserPreference",
            "setUserPreferences",
            "setUserPreference",
            "userNotificationAcknowledged"
    );
    private static final String USER_PREFERENCE_PERMISSION = "manageUsers";

    // The engine operation that deletes a user. Guarded so the last admin user
    // cannot be removed via the Users panel, which would otherwise leave the
    // system with zero admins (rbac_user_role has no FK to the person table, so
    // RBAC never sees the deletion through its own role/assignment operations).
    // Also the only signal RBAC gets of a user delete, see DeletedUserCleanup.
    private static final String REMOVE_USER_OPERATION = "removeUser";

    // Maps operation name -> permission string (e.g., "getChannel" -> "viewChannels")
    private final Map<String, String> operationToPermission = new ConcurrentHashMap<>();

    // Maps extension operation name -> extension permission display name
    private final Map<String, String> extensionOperationToPermission = new ConcurrentHashMap<>();

    // Every core permission a role can be granted.
    private final Set<String> corePermissions = PermissionUtil.getAllCorePermissions();

    // Maps extension operation name ("<PLUGIN_POINT>#<op>") -> the permission its @MirthOperation label
    // declares, read once at startup from the servlet interfaces extensions register with the engine
    // (RegisteredOperationLabels). Kept apart from extensionOperationToPermission because that map's values
    // are the catalog of extension permissions the role editors list.
    private final Map<String, String> labelledOperationToPermission;

    // Maps extension task name (or "group/task" composite) -> permission display name.
    // Populated by addExtensionPermission from each ExtensionPermission's taskNames.
    // Exposed to the client so SecureAuthorizationController can gate plugin-supplied
    // task pane buttons and settings tabs without us hardcoding their names.
    private final Map<String, String> extensionTaskToPermission = new ConcurrentHashMap<>();

    // Maps extension permission display name -> the publishing plugin's name.
    // Exposed to the role editors so each plugin's permissions render under the
    // plugin's own header (e.g. "Thread Viewer") instead of a generic bucket.
    private final Map<String, String> extensionPermissionToPlugin = new ConcurrentHashMap<>();

    // "<roleId>\n<permission>" for each grant no plugin registers that reportUnregisteredGrants has
    // already logged, so each is logged once while the engine runs.
    private final Set<String> reportedUnregisteredGrants = ConcurrentHashMap.newKeySet();

    // Cache: userId -> cached auth info
    private final ConcurrentHashMap<Integer, UserAuthCache> cache = new ConcurrentHashMap<>();

    // The engine's plugin-settings calls, decided before the permission lookup.
    private final PluginSettingsGuard pluginSettingsGuard = new PluginSettingsGuard();

    // A deleted user's assignment row, removed on the next request after the engine's delete.
    private final DeletedUserCleanup deletedUsers = DeletedUserCleanup.create(this::invalidateCache);

    /**
     * Builds the operation→permission maps immediately so every later
     * {@link #isUserAuthorized} call is a pure map lookup. The engine's
     * {@code DefaultAuthorizationController.create} factory instantiates
     * this class once at server startup, after it has loaded the extensions'
     * metadata and set which are enabled (OIE 4.7.0 {@code Mirth.startup}: the
     * extension status step comes before the web server and the plugins start).
     */
    public RbacAuthorizationController() {
        super();
        buildOperationPermissionMap();
        Map<String, String> labels;
        try {
            labels = RegisteredOperationLabels.read(extensionController());
        } catch (Exception | LinkageError e) {
            // A failure costs only the labels: those operations stay unknown, as before rbac read them.
            log.error("RBAC: could not read the permission labels of the extensions' registered servlet interfaces", e);
            labels = Map.of();
        }
        labelledOperationToPermission = Map.copyOf(labels);
        log.info("Read {} permission labels from the extensions' registered servlet interfaces",
                labelledOperationToPermission.size());
        log.info("RBAC AuthorizationController initialized");
    }

    private static ExtensionController extensionController() {
        try {
            return ControllerFactory.getFactory().createExtensionController();
        } catch (Exception e) {
            log.error("Could not reach the engine's extension controller; no extension operation labels were read", e);
            return null;
        }
    }

    private void buildOperationPermissionMap() {
        // For each core permission constant, use OperationUtil to find all operation names
        // that are annotated with that permission, then build the reverse map.
        //
        // The try-catch sits INSIDE the loop on purpose: operations left unmapped fall
        // into the "unknown operation -> allow" branch of isUserAuthorized, so a single
        // failed scan aborting the rest would silently weaken authorization for every
        // permission after the failure. One bad permission must cost only its own entries.
        int failures = 0;
        for (String permissionName : corePermissions) {
            try {
                String[] opNames = OperationUtil.getOperationNamesForPermission(permissionName);
                for (String opName : opNames) {
                    operationToPermission.put(opName, permissionName);
                }
            } catch (Exception e) {
                failures++;
                log.error("Failed to map operations for permission '{}'", NameCharacters.forLog(permissionName), e);
            }
        }
        if (failures > 0 || operationToPermission.isEmpty()) {
            log.error("Operation-to-permission map is DEGRADED: {} of {} permission scans failed, "
                    + "{} entries mapped. Operations gated by unmapped permissions will be allowed "
                    + "for any authenticated user.",
                    failures, corePermissions.size(), operationToPermission.size());
        } else {
            log.info("Built operation-to-permission map with {} entries", operationToPermission.size());
        }
        // After the check above, so these entries can't hide a scan that found nothing.
        // putIfAbsent: if an engine version gives these a permission, that one wins.
        for (String opName : USER_PREFERENCE_OPERATIONS) {
            operationToPermission.putIfAbsent(opName, USER_PREFERENCE_PERMISSION);
        }
    }

    /**
     * Decides whether a user may invoke a given operation.
     *
     * <p>Allow paths, in order:</p>
     * <ol>
     *   <li>The user is assigned to the admin role (full bypass)</li>
     *   <li>The {@code operation} is {@code null} (engine corner case)</li>
     *   <li>The operation name is on the infrastructure whitelist (login,
     *       getMyPermissions, etc.)</li>
     *   <li>The operation is a self-user edit and the target user id in
     *       {@code parameterMap} matches the caller</li>
     *   <li>The user's role grants the required permission: registered by an
     *       extension, labelled on an operation of a servlet interface an
     *       extension registers (when a role can be granted that permission),
     *       or core, looked up in that order</li>
     *   <li>The operation has no permission mapping at all (unknown
     *       operation; documented in the design review and intentionally
     *       allowed today)</li>
     * </ol>
     *
     * <p>Denial throws {@link MirthApiException} with a 403 status and a
     * custom reason phrase naming the missing permission, so the admin UI
     * can surface a meaningful error instead of a generic "forbidden".</p>
     *
     * @param userId       caller's engine user id; {@code null} treated as no role
     * @param operation    the operation being invoked (engine wraps the
     *                     @MirthOperation annotation into this); may be null
     * @param parameterMap operation parameter values keyed by their
     *                     {@code @Param} name; used by the self-edit
     *                     carve-out
     * @param address      caller's IP address (for the audit log only)
     * @param audit        if true, dispatch a {@code ServerEvent} describing
     *                     this authorization decision
     * @return always {@code true} when authorized
     * @throws ControllerException  for unexpected internal failures
     * @throws MirthApiException    (a {@code RuntimeException} subtype) with
     *                              a 403 status when denied
     */
    @Override
    public boolean isUserAuthorized(Integer userId, Operation operation, Map<String, Object> parameterMap, String address, boolean audit) throws ControllerException {
        deletedUsers.run();
        boolean allowed = decide(userId, operation, parameterMap, address, audit);
        if (allowed && operation != null && REMOVE_USER_OPERATION.equals(operation.getName())
                && parameterMap != null && parameterMap.get("userId") instanceof Integer target) {
            // The engine deletes the user right after this; the row goes on the next request.
            deletedUsers.expect(target, DeletedUserCleanup.usernameOf(target));
        }
        return allowed;
    }

    /** The decision itself; see {@link #isUserAuthorized}. */
    private boolean decide(Integer userId, Operation operation, Map<String, Object> parameterMap, String address, boolean audit) throws ControllerException {
        // Lockout guard: refuse to delete the last admin user, even for admins.
        // This sits ahead of the admin bypass on purpose — an admin deleting the
        // only admin (including themselves) would otherwise lock everyone out.
        if (operation != null && REMOVE_USER_OPERATION.equals(operation.getName())
                && wouldRemoveLastAdmin(parameterMap)) {
            if (audit) {
                auditAuthorizationRequest(userId, operation, parameterMap, ServerEvent.Outcome.FAILURE, address);
            }
            log.warn("RBAC: blocked deletion of the last admin user");
            throw forbidden("Cannot delete the last administrator; assign another user to the Administrator role first");
        }

        // Admin bypass: anyone holding the admin role gets through.
        if (isAdminUser(userId)) {
            return auditAndAllow(audit, userId, operation, parameterMap, address);
        }

        if (operation == null) {
            return auditAndAllow(audit, userId, operation, parameterMap, address);
        }

        // Admin-only operations, and the engine's plugin-settings calls for rbac's own settings or
        // for a name that isn't exactly an installed extension's: admins returned above, so this
        // caller isn't one.
        String refusal = ADMIN_ONLY_OPERATIONS.get(operation.getName());
        if (refusal == null) {
            refusal = pluginSettingsGuard.refusal(operation);
        }
        if (refusal != null) {
            if (audit) {
                auditAuthorizationRequest(userId, operation, parameterMap, ServerEvent.Outcome.FAILURE, address);
            }
            throw forbidden(refusal);
        }

        // Allow infrastructure operations needed for UI login/setup
        if (INFRASTRUCTURE_OPERATIONS.contains(operation.getName())) {
            return auditAndAllow(audit, userId, operation, parameterMap, address);
        }

        // A user can always edit their own user record (profile + password)
        // regardless of role. Required so the forced password change on first
        // login doesn't lock out users whose role lacks manageUsers.
        if (isSelfUserOperation(userId, operation, parameterMap)) {
            return auditAndAllow(audit, userId, operation, parameterMap, address);
        }

        String operationName = operation.getName();
        boolean authorized = false;
        String deniedPermission = null;

        UserAuthCache userAuth = null;
        try {
            userAuth = getUserAuth(userId);

            if (userAuth == null) {
                // No role assigned -> deny
                authorized = false;
                deniedPermission = "any (no role assigned)";
            } else {
                // First check extension permissions: registered ones, then labels
                String extPermission = extensionOperationToPermission.get(operationName);
                if (extPermission == null) {
                    extPermission = enforceableLabel(operationName);
                }
                if (extPermission != null) {
                    if (userAuth.grantedPermissions.contains(extPermission)) {
                        authorized = true;
                    } else {
                        deniedPermission = extPermission;
                    }
                } else {
                    // Check core permissions
                    String permissionName = operationToPermission.get(operationName);
                    if (permissionName != null) {
                        if (userAuth.grantedPermissions.contains(permissionName)) {
                            authorized = true;
                        } else {
                            deniedPermission = permissionName;
                        }
                    } else {
                        // Unknown operation — neither a core nor extension permission mapping was
                        // registered for it. Possible causes: (a) an engine endpoint whose
                        // @MirthOperation declares no permission (dozens in 4.7.0); (b) a plugin
                        // endpoint declared without one; (c) a label naming a permission no role
                        // can be granted (see enforceableLabel); (d) a case we missed.
                        //
                        // Policy: allow. Defense-in-depth (deny) would break plugin operations
                        // whose permission we have not seen, which is a worse failure mode than
                        // letting an authenticated user with any role through. Logged as a warning
                        // so operators auditing the server can see what's slipping through.
                        log.warn("RBAC: allowing unknown operation '{}' for user {} (no permission mapping)",
                                NameCharacters.forLog(operationName), userId);
                        authorized = true;
                    }
                }
            }
        } catch (Exception e) {
            log.error("Error checking authorization for user {} operation {}", userId, NameCharacters.forLog(operationName), e);
            deniedPermission = "unknown (error)";
        }

        if (authorized) {
            return auditAndAllow(audit, userId, operation, parameterMap, address);
        }

        // Denied: audit and log.
        if (audit) {
            auditAuthorizationRequest(userId, operation, parameterMap, ServerEvent.Outcome.FAILURE, address);
        }

        // For @DontCheckAuthorized engine reads, return false instead of throwing so the
        // engine servlet performs its own graceful degradation (empty result / self-only)
        // rather than surfacing a hard 403. Throwing here would defeat that design and, for
        // getAllUsers, break limited-user login. Gated ops still throw so the client shows
        // the descriptive "Missing permission" reason.
        if (DEGRADABLE_OPERATIONS.contains(operationName)) {
            log.debug("RBAC: User {} not authorized for degradable operation '{}'; returning false "
                    + "for engine-side graceful degradation", userId, NameCharacters.forLog(operationName));
            return false;
        }

        log.warn("RBAC: User {} denied for operation '{}' (requires permission '{}')", userId,
                NameCharacters.forLog(operationName), NameCharacters.forLog(deniedPermission));
        reportUnregisteredGrants(userAuth);
        throw forbidden("Missing permission: " + deniedPermission);
    }

    /**
     * When a user is refused for a missing permission, logs each permission the user's role holds
     * that neither the engine nor any installed plugin registers, once per role and permission while
     * the engine runs. The other refusals don't log it: the last-admin, admin-only and plugin-settings
     * refusals, and a degradable read answered "not authorized". A role keeps such a grant when a
     * plugin renames its permission or is removed, because grants are stored by display name. This
     * runs at a refusal, not at startup, because the engine registers the plugins' permissions only
     * after every plugin's start() has run; a refusal in the first moments of startup can still log a
     * grant that is in fact registered.
     */
    private void reportUnregisteredGrants(UserAuthCache userAuth) {
        if (userAuth == null || userAuth.isAdmin || userAuth.grantedPermissions == null) {
            return;
        }
        for (String permission : userAuth.grantedPermissions) {
            if (isGrantable(permission)) {
                continue;
            }
            if (reportedUnregisteredGrants.add(userAuth.roleId + "\n" + permission)) {
                log.warn("RBAC: role '{}' holds the permission '{}', which no installed plugin registers. "
                        + "If a plugin renamed it, grant the role the new name.",
                        NameCharacters.forLog(userAuth.roleName), NameCharacters.forLog(permission));
            }
        }
    }

    /**
     * Builds a {@link MirthApiException} carrying a 403 status with a custom
     * reason phrase. The {@code RuntimeException} nature bypasses
     * {@code MirthServlet}'s checked-exception handling so the reason phrase
     * reaches the client's error dialog intact.
     *
     * @param reason human-readable denial reason, surfaced to the client
     * @return the exception to throw
     */
    static MirthApiException forbidden(String reason) {
        return new MirthApiException(Response.status(new Response.StatusType() {
            @Override
            public int getStatusCode() { return 403; }
            @Override
            public Response.Status.Family getFamily() { return Response.Status.Family.CLIENT_ERROR; }
            @Override
            public String getReasonPhrase() { return reason; }
        }).build());
    }

    /**
     * Determines whether a {@code removeUser} operation would delete the last
     * remaining administrator.
     *
     * @param parameterMap the operation parameters; the target user id is read
     *                     from the {@code "userId"} key
     * @return {@code true} only if the target user is currently assigned to the
     *         admin role and is the sole user holding it; {@code false} on any
     *         uncertainty (missing param, no admin role, RBAC not initialized,
     *         or a lookup error) so user management is never blocked spuriously
     */
    private boolean wouldRemoveLastAdmin(Map<String, Object> parameterMap) {
        if (parameterMap == null) {
            return false;
        }
        Object target = parameterMap.get("userId");
        if (!(target instanceof Integer targetUserId)) {
            return false;
        }
        try {
            RbacRepository repo = RbacRepository.getInstance();
            Integer adminRoleId = repo.getAdminRoleId();
            if (adminRoleId == null) {
                return false;
            }
            Integer targetRoleId = repo.getUserRoleId(targetUserId);
            if (targetRoleId == null || !targetRoleId.equals(adminRoleId)) {
                return false; // target user isn't an admin
            }
            return repo.countUsersByRoleId(adminRoleId) <= 1; // target is the last admin
        } catch (Exception e) {
            // RBAC not initialized or a lookup failed — don't block user management.
            log.debug("RBAC: could not evaluate the last-admin guard for user deletion", e);
            return false;
        }
    }

    /**
     * The permission an operation's {@code @MirthOperation} label declares, when a role can be
     * granted it: a core permission, or one an extension has registered. A label naming anything
     * else would refuse the operation to every user but admins, with nothing in the role editors
     * to grant, so the operation is treated as having no permission instead (allowed, with a
     * warning), as it was before rbac read labels.
     *
     * @param operationName the runtime operation name, {@code <PLUGIN_POINT>#<operation>}
     * @return the permission to require, or {@code null} for none
     */
    /** Whether a role can be granted this permission: a core permission, or one an installed plugin registers. */
    private boolean isGrantable(String permission) {
        return corePermissions.contains(permission) || extensionPermissionToPlugin.containsKey(permission)
                || extensionOperationToPermission.containsValue(permission);
    }

    private String enforceableLabel(String operationName) {
        String label = labelledOperationToPermission.get(operationName);
        if (label == null) {
            return null;
        }
        if (isGrantable(label)) {
            return label;
        }
        log.warn("RBAC: operation '{}' is labelled '{}', which no role can be granted; treating it as having no permission",
                NameCharacters.forLog(operationName), NameCharacters.forLog(label));
        return null;
    }

    /**
     * Registers a plugin-supplied extension permission so {@link #isUserAuthorized}
     * can check it. The engine invokes this once per registered permission
     * during extension startup.
     *
     * @param extensionPermission permission descriptor including its display
     *                            name (what users hold) and the operation names
     *                            it gates; {@code null} is silently ignored
     */
    @Override
    public void addExtensionPermission(ExtensionPermission extensionPermission) {
        if (extensionPermission == null) {
            return;
        }

        String permissionDisplayName = extensionPermission.getDisplayName();
        // Extension-servlet operations reach isUserAuthorized as the COMPOSITE name
        // "<extensionName>#<opName>" (the engine wraps them in ExtensionOperation, whose
        // getName() prepends the plugin name). Registering by the bare opName here caused
        // the lookup in isUserAuthorized to miss and fall through to the allow-unknown
        // fallback, leaving every extension's permission-gated endpoints unenforced -
        // including RBAC's own /roles management ops, which let any role-holder self-assign
        // the admin role. Keying by the composite name makes the lookup match and is
        // collision-free across plugins (a null/blank extensionName falls back to bare).
        String extensionName = extensionPermission.getExtensionName();
        if (permissionDisplayName != null && extensionName != null && !extensionName.isEmpty()) {
            // A name another plugin already registered goes to the later plugin, as before;
            // both plugins' operations stay gated by it. Logged so the clash is visible.
            String earlier = extensionPermissionToPlugin.put(permissionDisplayName, extensionName);
            if (earlier != null && !earlier.equals(extensionName)) {
                log.warn("RBAC: plugins '{}' and '{}' both register a permission named '{}'. The role editors "
                        + "list it under '{}', and granting it allows the operations of both.",
                        NameCharacters.forLog(earlier), NameCharacters.forLog(extensionName),
                        NameCharacters.forLog(permissionDisplayName), NameCharacters.forLog(extensionName));
            }
        }
        String prefix = (extensionName != null && !extensionName.isEmpty()) ? extensionName + "#" : "";
        String[] operationNames = extensionPermission.getOperationNames();
        if (operationNames != null) {
            for (String opName : operationNames) {
                String key = prefix + opName;
                extensionOperationToPermission.put(key, permissionDisplayName);
                log.debug("Registered extension operation->permission: {} -> {}", NameCharacters.forLog(key),
                        NameCharacters.forLog(permissionDisplayName));
            }
        }

        String[] taskNames = extensionPermission.getTaskNames();
        if (taskNames != null) {
            for (String taskName : taskNames) {
                extensionTaskToPermission.put(taskName, permissionDisplayName);
                log.debug("Registered extension task->permission: {} -> {}", NameCharacters.forLog(taskName),
                        NameCharacters.forLog(permissionDisplayName));
            }
        }
    }

    /**
     * @param userId    caller's engine user id
     * @param operation the operation being invoked (ignored here; signature
     *                  required by the parent class)
     * @return {@code true} if the user's role is restricted (to some channels, or to
     *         none) or the user has no role at all; {@code false} for admins and for
     *         users whose role sees every channel
     * @throws ControllerException for unexpected internal failures
     */
    @Override
    public boolean doesUserHaveChannelRestrictions(Integer userId, Operation operation) throws ControllerException {
        if (isAdminUser(userId)) {
            return false;
        }

        UserAuthCache userAuth = getUserAuth(userId);
        if (userAuth == null) {
            return true; // No role = restricted from everything
        }

        return userAuth.hasChannelRestrictions;
    }

    /**
     * Returns a predicate the engine uses to filter channel-scoped data
     * (dashboard listings, deploys, exports) per request.
     *
     * @param userId    caller's engine user id
     * @param operation the operation being invoked (ignored here)
     * @return {@code null} (meaning "no filtering, all channels visible") for
     *         admins and for users with unrestricted roles; a deny-all
     *         predicate for users with no role; a set-membership predicate
     *         for users with channel restrictions
     * @throws ControllerException for unexpected internal failures
     */
    @Override
    public ChannelAuthorizer getChannelAuthorizer(Integer userId, Operation operation) throws ControllerException {
        if (isAdminUser(userId)) {
            return null;
        }

        UserAuthCache userAuth = getUserAuth(userId);
        if (userAuth == null) {
            return channelId -> false;
        }

        if (!userAuth.hasChannelRestrictions) {
            return null;
        }

        Set<String> allowedChannels = userAuth.allowedChannelIds;
        return channelId -> allowedChannels.contains(channelId);
    }

    /**
     * Notification hook for engine-side username changes. RBAC keys all
     * its state by user id (never username), so this is a no-op.
     *
     * @param oldName the previous username (unused)
     * @param newName the new username (unused)
     */
    @Override
    public void usernameChanged(String oldName, String newName) throws ControllerException {
        // No-op: we use user IDs, not usernames
    }

    /**
     * Returns true if the user is currently assigned to the admin role.
     * The admin bypass replaces the prior hardcoded {@code userId == 1} check;
     * any user assigned to the role flagged {@code is_admin} skips permission
     * checks entirely.
     */
    boolean isAdminUser(Integer userId) {
        if (userId == null) {
            return false;
        }
        UserAuthCache userAuth = getUserAuth(userId);
        return userAuth != null && userAuth.isAdmin;
    }

    // ========== Cache Management ==========

    /**
     * Sentinel stored in the cache to represent "we looked this user up and
     * they have no role." {@link java.util.concurrent.ConcurrentHashMap#computeIfAbsent}
     * does not cache {@code null} returns, so without a sentinel every
     * authorization check for a no-role user would re-query the database.
     * {@link #getUserAuth} collapses this sentinel back to {@code null}
     * so the existing caller contract (null = deny) is unchanged.
     */
    private static final UserAuthCache NO_ROLE = new UserAuthCache();

    private UserAuthCache getUserAuth(Integer userId) {
        if (userId == null) {
            return null;
        }

        UserAuthCache cached = cache.computeIfAbsent(userId, this::loadUserAuth);
        return cached == NO_ROLE ? null : cached;
    }

    private UserAuthCache loadUserAuth(Integer userId) {
        try {
            RbacRepository repo = RbacRepository.getInstance();
            Integer roleId = repo.getUserRoleId(userId);
            if (roleId == null) {
                return NO_ROLE;
            }

            Role role = repo.getRoleById(roleId);
            if (role == null) {
                return NO_ROLE;
            }

            UserAuthCache authCache = new UserAuthCache();
            authCache.isAdmin = role.isAdmin();
            authCache.roleId = roleId;
            authCache.roleName = role.getName();
            // Defensive copies — the cache must own its state, not share references
            // with Role instances that may be mutated elsewhere.
            authCache.grantedPermissions = role.getPermissions() != null
                    ? Set.copyOf(role.getPermissions())
                    : Set.of();

            // A restricted role with no channels sees none: the authorizer then matches nothing.
            Set<String> channelIds = role.getChannelIds();
            authCache.hasChannelRestrictions = role.isRestricted();
            authCache.allowedChannelIds = role.isRestricted() && channelIds != null
                    ? Set.copyOf(channelIds) : Set.of();

            return authCache;
        } catch (Exception e) {
            log.error("Failed to load auth cache for user {}", userId, e);
            return null;
        }
    }

    private boolean isSelfUserOperation(Integer callerUserId, Operation operation, Map<String, Object> parameterMap) {
        if (callerUserId == null || operation == null || parameterMap == null) {
            return false;
        }
        if (!SELF_USER_OPERATIONS.contains(operation.getName())
                && !USER_PREFERENCE_OPERATIONS.contains(operation.getName())) {
            return false;
        }
        Object target = parameterMap.get("userId");
        if (target instanceof Integer) {
            return callerUserId.equals(target);
        }
        return false;
    }

    /**
     * Used by {@code RbacServlet.getMyPermissions} to enumerate every
     * extension permission currently registered, so admin UI users see the
     * full set when their role is the admin role.
     *
     * @return distinct display names of every registered extension permission,
     *         in registration order (best-effort given that the underlying
     *         map is concurrent)
     */
    public Set<String> getExtensionPermissionNames() {
        // Union both sources: a permission declared with only taskNames (no
        // operationNames) still belongs in the catalog.
        Set<String> names = new LinkedHashSet<>(extensionOperationToPermission.values());
        names.addAll(extensionPermissionToPlugin.keySet());
        return names;
    }

    /**
     * Returns each registered extension permission's publishing plugin, keyed
     * by permission display name. The role editors use this to render plugin
     * permissions under the plugin's own header (e.g. "Thread Viewer") instead
     * of a generic bucket.
     *
     * @return a fresh copy of the current map; never {@code null}
     */
    public Map<String, String> getExtensionPermissionGroups() {
        return new LinkedHashMap<>(extensionPermissionToPlugin);
    }

    /**
     * Returns the task→permission mappings declared by installed plugins via
     * their {@link ExtensionPermission#getTaskNames()} arrays.
     *
     * <p>Keys may be a bare task name (e.g. {@code "viewChannelHistory"}) or a
     * group-prefixed composite (e.g. {@code "settings_FooPlugin/doRefresh"}).
     * The client merges this into its own task-permission maps so plugin
     * buttons and settings tabs can be gated client-side without us
     * hardcoding plugin-specific entries.</p>
     *
     * @return a fresh copy of the current map; never {@code null}
     */
    public Map<String, String> getExtensionTaskPermissions() {
        return new LinkedHashMap<>(extensionTaskToPermission);
    }

    /**
     * Dispatches a success audit event if requested and returns true. Used by
     * every "allow" branch of {@link #isUserAuthorized} so the success-audit
     * boilerplate lives in one place.
     */
    private boolean auditAndAllow(boolean audit, Integer userId, Operation operation,
                                   Map<String, Object> parameterMap, String address) {
        if (audit) {
            auditAuthorizationRequest(userId, operation, parameterMap, ServerEvent.Outcome.SUCCESS, address);
        }
        return true;
    }

    /**
     * Drops every cached user-auth entry. Called from {@code RbacServlet}
     * after any role or user-role mutation, so the next decision for any
     * user reflects the latest persistent state.
     */
    public void invalidateCache() {
        cache.clear();
        log.debug("RBAC auth cache invalidated");
    }

    /**
     * Drops one user's cached auth entry. Useful when a mutation is
     * known to affect a specific user (avoids hammering the DB for
     * unrelated users on the next request).
     *
     * <p>Also called by reflection from outside plugins (gibson9583/oie-oidc-auth,
     * the upcoming diridium-com/oie-ldap-plugin) after they assign a role through
     * {@link RbacRepository#assignUserRole(int, int)}.
     * Keep it public, non-static and taking {@code Integer};
     * {@code ReflectionCallerContractTest} pins it. Those outside calls are
     * deprecated in favour of {@link UserRoles}, which refreshes the cache itself.</p>
     *
     * @param userId engine user id whose cache entry should be removed;
     *               {@code null} is silently ignored
     */
    public void invalidateCache(Integer userId) {
        if (userId != null) {
            cache.remove(userId);
        }
    }

    // ========== Inner Classes ==========

    /**
     * Per-user authorization snapshot. Fields are set once in
     * {@link #loadUserAuth} and never mutated after the cache's
     * {@code put} publishes the reference. The {@code ConcurrentHashMap.put}
     * provides the necessary happens-before for readers; fields stay
     * non-final to keep {@code loadUserAuth} simple.
     */
    private static class UserAuthCache {
        boolean isAdmin;
        int roleId;
        String roleName;
        Set<String> grantedPermissions;
        boolean hasChannelRestrictions;
        Set<String> allowedChannelIds;
    }
}
