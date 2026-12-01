// SPDX-FileCopyrightText: Copyright 2026 Diridium Technologies Inc.
// SPDX-License-Identifier: MPL-2.0

package com.diridium.rbac;

import java.util.List;

import com.mirth.connect.client.core.ControllerException;
import com.mirth.connect.server.controllers.AuthorizationController;
import com.mirth.connect.server.controllers.ConfigurationController;
import com.mirth.connect.server.controllers.ControllerFactory;
import com.mirth.connect.server.controllers.DefaultAuthorizationController;

/**
 * Lets another plugin set a user's role, for example from a directory's groups at sign-in. This class exists only
 * for other plugins.
 *
 * <p>Call it by reflection, with no compile-time dependency on rbac: look the class up by name with
 * {@code Class.forName("com.diridium.rbac.UserRoles")} and call its static methods with
 * {@code getMethod(...).invoke(null, ...)}. When the class isn't found, rbac isn't installed or is older than the
 * first version that has it. {@code UserRolesContractTest} pins the class name, its public methods and the codes
 * {@link #assign} returns.</p>
 *
 * <p>Roles are named, never numbered: role ids differ between engines, for example after a role export and
 * import. Names are compared exactly, the same on every database.</p>
 *
 * <p>{@link #assign} applies the rules the Administrator's Assign Role does: the last user holding the admin role is
 * never moved off it, and assignments run one at a time with every other role change on this engine. A user delete
 * doesn't take part: the engine deletes the user after rbac allows it. It writes an audit event naming the calling
 * plugin and refreshes that user's cached permissions on this engine.</p>
 */
public final class UserRoles {

    /** {@link #assign}: the user now holds the role. */
    public static final String ASSIGNED = "ASSIGNED";
    /** {@link #assign}: the user already held the role; nothing changed. */
    public static final String ALREADY_ASSIGNED = "ALREADY_ASSIGNED";
    /** {@link #assign}: no role has exactly that name; nothing changed. */
    public static final String NO_SUCH_ROLE = "NO_SUCH_ROLE";
    /** {@link #assign}: the user is the last user holding the admin role and keeps it; nothing changed. */
    public static final String LAST_ADMIN = "LAST_ADMIN";
    /** {@link #assign}: rbac hasn't started, or its database tables aren't usable; nothing changed. */
    public static final String NOT_READY = "NOT_READY";

    private UserRoles() {
    }

    /** @return whether rbac has started and can read and change roles */
    public static boolean isReady() {
        return MigrationStatus.isOk() && RbacRepository.instanceIfStarted() != null;
    }

    /**
     * @return every role's name, in the order the roles were created
     * @throws IllegalStateException when rbac isn't ready
     */
    public static List<String> roleNames() {
        return service().roleNames();
    }

    /**
     * @return the admin role's name, or null when there is no admin role
     * @throws IllegalStateException when rbac isn't ready
     */
    public static String adminRoleName() {
        return service().adminRoleName();
    }

    /**
     * @param userId the engine user id
     * @return the name of the role the user holds, or null when the user holds none
     * @throws IllegalStateException when rbac isn't ready
     */
    public static String currentRoleName(int userId) {
        return service().currentRoleName(userId);
    }

    /**
     * Gives a user a role.
     *
     * @param userId       the engine user id
     * @param roleName     the role's exact name
     * @param callerPlugin the calling plugin's name, recorded in the audit event
     * @return {@link #ASSIGNED}, {@link #ALREADY_ASSIGNED}, {@link #NO_SUCH_ROLE}, {@link #LAST_ADMIN} or
     *         {@link #NOT_READY}
     * @throws IllegalArgumentException when no engine user has that id; nothing changes
     * @throws RuntimeException         on an unexpected failure, such as the database being unreachable; the role is
     *                                  then unchanged
     */
    public static String assign(int userId, String roleName, String callerPlugin) {
        if (!isReady()) {
            return NOT_READY;
        }
        return service().assign(userId, roleName, callerPlugin);
    }

    private static UserRolesService service() {
        RbacRepository repo = RbacRepository.instanceIfStarted();
        if (repo == null || !MigrationStatus.isOk()) {
            throw new IllegalStateException("Role-Based Access Control has not started");
        }
        RbacAuditLog auditLog = new RbacAuditLog(ControllerFactory.getFactory().createEventController(),
                ConfigurationController.getInstance().getServerId());
        return new UserRolesService(repo, new AdminRoleGuard(repo, PermissionUtil::getAllCorePermissions), auditLog,
                UserRoles::refreshCachedPermissions, DeletedUserCleanup::usernameOf, UserRoles::userExists);
    }

    /** Whether the engine has a user with this id. Also used by the REST assign call. */
    static boolean userExists(int userId) {
        try {
            return ControllerFactory.getFactory().createUserController().getUser(userId, null) != null;
        } catch (ControllerException e) {
            throw new IllegalStateException("The engine's users could not be read", e);
        }
    }

    private static void refreshCachedPermissions(int userId) {
        AuthorizationController controller = DefaultAuthorizationController.create();
        if (controller instanceof RbacAuthorizationController) {
            ((RbacAuthorizationController) controller).invalidateCache(userId);
        }
    }
}
