// SPDX-FileCopyrightText: Copyright 2026 Diridium Technologies Inc.
// SPDX-License-Identifier: MPL-2.0

package com.diridium.rbac;

import java.util.ArrayList;
import java.util.List;
import java.util.function.IntConsumer;
import java.util.function.IntFunction;
import java.util.function.IntPredicate;

/**
 * What {@link UserRoles} does once rbac has started, with its collaborators passed in so it can be tested
 * without an engine. Role names are compared exactly, the same on every database.
 */
class UserRolesService {

    private final RbacRepository repo;
    private final AdminRoleGuard adminGuard;
    private final RbacAuditLog auditLog;
    private final IntConsumer userCacheInvalidator;
    private final IntFunction<String> usernameOf;
    private final IntPredicate userExists;

    /**
     * @param repo                 persistence layer
     * @param adminGuard           the last-admin rule
     * @param auditLog             records the change
     * @param userCacheInvalidator drops one user's cached permissions
     * @param usernameOf           the engine's name for a user id, for the audit event
     * @param userExists           whether the engine has a user with that id
     */
    UserRolesService(RbacRepository repo, AdminRoleGuard adminGuard, RbacAuditLog auditLog,
            IntConsumer userCacheInvalidator, IntFunction<String> usernameOf, IntPredicate userExists) {
        this.repo = repo;
        this.adminGuard = adminGuard;
        this.auditLog = auditLog;
        this.userCacheInvalidator = userCacheInvalidator;
        this.usernameOf = usernameOf;
        this.userExists = userExists;
    }

    List<String> roleNames() {
        return new ArrayList<>(repo.getAllRoleNames());
    }

    String adminRoleName() {
        return nameOf(repo.getAdminRoleId());
    }

    String currentRoleName(int userId) {
        return nameOf(repo.getUserRoleId(userId));
    }

    String assign(int userId, String roleName, String callerPlugin) {
        // A wrong id would be assigned and inherited by a user the engine creates later with that id.
        if (!userExists.test(userId)) {
            throw new IllegalArgumentException("No engine user has the id " + userId);
        }
        // The name lookup only reads, so it runs before the lock: a burst of sign-ins then holds the lock only for
        // the user's current role, the last-admin check and the write. A role deleted in between makes the write
        // fail on the foreign key to rbac_role, which throws.
        Integer roleId = roleIdNamedExactly(roleName);
        if (roleId == null) {
            return UserRoles.NO_SUCH_ROLE;
        }
        // ponytail: one lock for every role change on this engine; take it only for changes to or from the admin
        // role if sign-in bursts queue on it.
        synchronized (AdminRoleGuard.ROLE_CHANGES) {
            if (roleId.equals(repo.getUserRoleId(userId))) {
                return UserRoles.ALREADY_ASSIGNED;
            }
            if (adminGuard.leavesNoAdmin(userId, roleId)) {
                return UserRoles.LAST_ADMIN;
            }
            repo.assignUserRole(userId, roleId);
        }
        userCacheInvalidator.accept(userId);
        auditLog.pluginAssignment(userId, usernameOf.apply(userId), roleName, callerPlugin);
        return UserRoles.ASSIGNED;
    }

    /**
     * The role's id when a role has exactly this name, or null. The database lookup ignores case where the
     * database's collation does (MySQL and SQL Server by default), so its answer is checked against the name.
     */
    private Integer roleIdNamedExactly(String roleName) {
        if (roleName == null) {
            return null;
        }
        Integer roleId = repo.findRoleIdByName(roleName);
        if (roleId == null) {
            return null;
        }
        Role role = repo.getRoleById(roleId);
        return role != null && roleName.equals(role.getName()) ? roleId : null;
    }

    private String nameOf(Integer roleId) {
        if (roleId == null) {
            return null;
        }
        Role role = repo.getRoleById(roleId);
        return role != null ? role.getName() : null;
    }
}
