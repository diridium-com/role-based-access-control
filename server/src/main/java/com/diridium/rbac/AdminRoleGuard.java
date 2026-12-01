// SPDX-FileCopyrightText: Copyright 2025-2026 Diridium Technologies Inc.
// SPDX-License-Identifier: MPL-2.0

package com.diridium.rbac;

import java.util.HashSet;
import java.util.Set;
import java.util.function.Supplier;

import javax.ws.rs.core.Response;
import javax.ws.rs.core.Response.Status;

import com.mirth.connect.client.core.api.MirthApiException;

/**
 * Enforces the admin-role invariants on every mutation.
 *
 * <p>The "admin role" is identified by the {@code is_admin} flag on
 * {@code rbac_role}. The flag is set once at seed time and never editable
 * from the UI or REST API. The role's name and description are cosmetic and
 * can be changed freely.</p>
 *
 * <p>Multiple users can be assigned to the admin role (multi-admin
 * deployments). The guard enforces an "admin floor": at least one user must
 * always hold the admin role, preventing accidental lockout.</p>
 *
 * <p>Protections:</p>
 * <ul>
 *   <li>The admin role must always retain the full core-permission set (the
 *       floor it is seeded with; admin access itself is by the is_admin flag,
 *       so extension perms are not part of the retention requirement)</li>
 *   <li>The admin role cannot have channel restrictions</li>
 *   <li>The admin role cannot be deleted</li>
 *   <li>The last admin user's role cannot be removed</li>
 *   <li>The last admin user cannot be reassigned to a non-admin role</li>
 * </ul>
 *
 * <p>When no admin role exists (edge case during bootstrap or after disaster),
 * the guard is permissive — there is no admin role to protect.</p>
 *
 * <p><b>Concurrency:</b> the floor checks for a user's role are check-then-act,
 * so {@link RoleService} and {@link UserRoles} hold {@link #ROLE_CHANGES} from
 * the check through the write. Two changes that each move one of the last two
 * admins off the admin role then run one at a time, and the second is refused.
 * A lock was considered and rejected on 2026-06-12, when only people changed
 * roles, through the Administrator, with a note to revisit if roles were ever
 * changed programmatically. Sign-in plugins now change roles at every sign-in,
 * and a restart doesn't undo the race in their case: {@link AdminRoleSeeder}
 * gives user 1 the admin role back only when user 1 has no role at all. The
 * lock covers one engine, not engines sharing one database. Outside plugins
 * that still call {@link RbacRepository#assignUserRole} directly don't take
 * it, and neither does a user delete: the engine deletes the user after
 * rbac's last-admin check allows it.</p>
 *
 * <p>Validation failures throw {@link MirthApiException} with
 * {@link Status#BAD_REQUEST} so the admin UI can surface a clean error code
 * + message instead of a wrapped {@link com.mirth.connect.client.core.ClientException}.</p>
 */
class AdminRoleGuard {

    /** Held from a floor check on a user's role through the write it allows; see the class comment. */
    static final Object ROLE_CHANGES = new Object();

    private final RbacRepository repo;
    private final Supplier<Set<String>> requiredPermissionsSupplier;

    /**
     * @param repo source of truth for which role is flagged is_admin and which
     *             users hold it
     * @param requiredPermissionsSupplier returns the core-permission floor the
     *                                    admin role must retain (the set the
     *                                    seeder grants it); evaluated lazily
     */
    AdminRoleGuard(RbacRepository repo, Supplier<Set<String>> requiredPermissionsSupplier) {
        this.repo = repo;
        this.requiredPermissionsSupplier = requiredPermissionsSupplier;
    }

    /**
     * Looks up the current admin role by its flag.
     *
     * @return the id of the role currently flagged {@code is_admin=true}, or
     *         {@code null} if no role carries the flag
     */
    Integer getAdminRoleId() {
        return repo.getAdminRoleId();
    }

    /**
     * Validates an incoming role update against the admin invariants.
     * Non-admin roles pass through with no checks; admin roles must keep
     * their full permission set and remain free of channel restrictions.
     *
     * @param roleId   the id of the role being updated
     * @param incoming the proposed new state of the role
     * @throws MirthApiException with {@link Status#BAD_REQUEST} if the
     *                           update would weaken the admin role
     */
    void validateRoleUpdate(int roleId, Role incoming) {
        Integer adminRoleId = getAdminRoleId();
        if (adminRoleId == null || roleId != adminRoleId) {
            return;
        }

        Set<String> incomingPerms = incoming.getPermissions() != null
                ? incoming.getPermissions()
                : Set.of();

        Set<String> required = new HashSet<>(requiredPermissionsSupplier.get());
        if (!incomingPerms.containsAll(required)) {
            throw badRequest("The admin role must retain all permissions; users assigned to it would otherwise lose access");
        }

        if (incoming.isRestricted() || (incoming.getChannelIds() != null && !incoming.getChannelIds().isEmpty())) {
            throw badRequest("The admin role cannot have channel restrictions");
        }
    }

    /**
     * Validates a role deletion against the admin invariants.
     *
     * @param roleId the id of the role being deleted
     * @throws MirthApiException with {@link Status#BAD_REQUEST} if the
     *                           role is the admin role
     */
    void validateRoleDeletion(int roleId) {
        Integer adminRoleId = getAdminRoleId();
        if (adminRoleId != null && roleId == adminRoleId) {
            throw badRequest("Cannot delete the admin role");
        }
    }

    /**
     * Validates removal of a user's role assignment. Refuses to leave zero
     * admins; an admin user can be unassigned only while at least one other
     * admin remains.
     *
     * @param userId the user whose role assignment is being removed
     * @throws MirthApiException with {@link Status#BAD_REQUEST} if removing
     *                           this user's role would leave zero admins
     */
    void validateUserRoleRemoval(int userId) {
        Integer adminRoleId = getAdminRoleId();
        if (adminRoleId == null) {
            return;
        }
        Integer currentRoleId = repo.getUserRoleId(userId);
        if (currentRoleId == null || !currentRoleId.equals(adminRoleId)) {
            return; // User isn't an admin; removal is fine
        }
        if (repo.countUsersByRoleId(adminRoleId) <= 1) {
            throw badRequest("Cannot remove the role assignment from the last admin user; assign another admin first");
        }
    }

    /**
     * Validates a user-role (re)assignment. Refuses to leave zero admins when
     * moving the last admin user to a non-admin role.
     *
     * @param userId    the user whose role is being (re)assigned
     * @param newRoleId the role id the user will hold after the assignment
     * @throws MirthApiException with {@link Status#BAD_REQUEST} if the
     *                           assignment would leave zero admins
     */
    void validateUserRoleAssignment(int userId, int newRoleId) {
        if (leavesNoAdmin(userId, newRoleId)) {
            throw badRequest("Cannot reassign the last admin user to a non-admin role; assign another admin first");
        }
    }

    /**
     * Whether giving the user this role would move the last admin user off the admin role.
     *
     * @param userId    the user whose role would change
     * @param newRoleId the role the user would hold
     * @return {@code true} when the user is the only user holding the admin role and the new role is another one
     */
    boolean leavesNoAdmin(int userId, int newRoleId) {
        Integer adminRoleId = getAdminRoleId();
        if (adminRoleId == null || newRoleId == adminRoleId) {
            return false; // no admin role to protect, or becoming or staying an admin
        }
        Integer currentRoleId = repo.getUserRoleId(userId);
        if (currentRoleId == null || !currentRoleId.equals(adminRoleId)) {
            return false; // wasn't an admin to begin with
        }
        return repo.countUsersByRoleId(adminRoleId) <= 1;
    }

    private static MirthApiException badRequest(String message) {
        return new MirthApiException(Response.status(Status.BAD_REQUEST).entity(message).build());
    }
}
