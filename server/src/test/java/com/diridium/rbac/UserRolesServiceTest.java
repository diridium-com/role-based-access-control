// SPDX-FileCopyrightText: Copyright 2026 Diridium Technologies Inc.
// SPDX-License-Identifier: MPL-2.0

package com.diridium.rbac;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * What {@link UserRoles} does for another plugin once rbac has started: each code {@code assign} returns, the
 * last-admin rule (the real {@link AdminRoleGuard}), the audit event and the one user's cache refresh.
 */
class UserRolesServiceTest {

    private static final int ADMIN_ROLE_ID = 1;
    private static final int BILLING_ROLE_ID = 7;

    private RbacRepository repo;
    private RbacAuditLog auditLog;
    private List<Integer> refreshed;
    private UserRolesService service;

    @BeforeEach
    void setUp() {
        repo = mock(RbacRepository.class);
        auditLog = mock(RbacAuditLog.class);
        refreshed = new ArrayList<>();
        when(repo.getAdminRoleId()).thenReturn(ADMIN_ROLE_ID);
        when(repo.getRoleById(ADMIN_ROLE_ID)).thenReturn(role(ADMIN_ROLE_ID, "Administrator"));
        when(repo.getRoleById(BILLING_ROLE_ID)).thenReturn(role(BILLING_ROLE_ID, "Billing"));
        when(repo.findRoleIdByName("Billing")).thenReturn(BILLING_ROLE_ID);
        service = new UserRolesService(repo, new AdminRoleGuard(repo, Set::of), auditLog, refreshed::add,
                id -> "user" + id, id -> id != 404);
    }

    @Test
    void assign_givesTheRole_refreshesThatUser_andRecordsThePlugin() {
        assertEquals(UserRoles.ASSIGNED, service.assign(12, "Billing", "OIDC Authentication"));
        verify(repo).assignUserRole(12, BILLING_ROLE_ID);
        assertEquals(List.of(12), refreshed);
        verify(auditLog).pluginAssignment(12, "user12", "Billing", "OIDC Authentication");
    }

    @Test
    void assign_theRoleTheUserHolds_changesNothing() {
        when(repo.getUserRoleId(12)).thenReturn(BILLING_ROLE_ID);
        assertEquals(UserRoles.ALREADY_ASSIGNED, service.assign(12, "Billing", "OIDC Authentication"));
        nothingChanged();
    }

    @Test
    void assign_aNameNoRoleHas_changesNothing() {
        assertEquals(UserRoles.NO_SUCH_ROLE, service.assign(12, "Payroll", "OIDC Authentication"));
        assertEquals(UserRoles.NO_SUCH_ROLE, service.assign(12, null, "OIDC Authentication"));
        nothingChanged();
    }

    @Test
    void assign_aNameDifferingOnlyInCase_isNoSuchRole_whereTheDatabaseIgnoresCase() {
        // MySQL and SQL Server find "Billing" for "billing"; the name must match exactly on every database.
        when(repo.findRoleIdByName("billing")).thenReturn(BILLING_ROLE_ID);
        assertEquals(UserRoles.NO_SUCH_ROLE, service.assign(12, "billing", "OIDC Authentication"));
        nothingChanged();
    }

    @Test
    void assign_movingTheLastAdminOff_leavesThemOnTheAdminRole() {
        when(repo.getUserRoleId(1)).thenReturn(ADMIN_ROLE_ID);
        when(repo.countUsersByRoleId(ADMIN_ROLE_ID)).thenReturn(1);
        assertEquals(UserRoles.LAST_ADMIN, service.assign(1, "Billing", "OIDC Authentication"));
        nothingChanged();
    }

    @Test
    void assign_movingOneOfTwoAdminsOff_isAllowed() {
        when(repo.getUserRoleId(1)).thenReturn(ADMIN_ROLE_ID);
        when(repo.countUsersByRoleId(ADMIN_ROLE_ID)).thenReturn(2);
        assertEquals(UserRoles.ASSIGNED, service.assign(1, "Billing", "OIDC Authentication"));
        verify(repo).assignUserRole(1, BILLING_ROLE_ID);
    }

    @Test
    void assign_aDatabaseFailure_throws_andRecordsNothing() {
        RbacRepositoryException failure = new RbacRepositoryException(new IllegalStateException("database down"));
        when(repo.getUserRoleId(12)).thenThrow(failure);
        assertEquals(failure, assertThrows(RbacRepositoryException.class,
                () -> service.assign(12, "Billing", "OIDC Authentication")));
        nothingChanged();
    }

    @Test
    void assign_aUserTheEngineDoesntHave_throws_andChangesNothing() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> service.assign(404, "Billing", "OIDC Authentication"));
        assertEquals("No engine user has the id 404", e.getMessage());
        nothingChanged();
    }

    @Test
    void roleNames_listsEveryRole_withoutLoadingTheirPermissions() {
        when(repo.getAllRoleNames()).thenReturn(List.of("Administrator", "Billing"));
        assertEquals(List.of("Administrator", "Billing"), service.roleNames());
        verify(repo, never()).getAllRoles();
    }

    @Test
    void adminRoleName_isTheFlaggedRole_orNullWithoutOne() {
        assertEquals("Administrator", service.adminRoleName());
        when(repo.getAdminRoleId()).thenReturn(null);
        assertNull(service.adminRoleName());
    }

    @Test
    void currentRoleName_isTheUsersRole_orNullWithoutOne() {
        when(repo.getUserRoleId(12)).thenReturn(BILLING_ROLE_ID);
        assertEquals("Billing", service.currentRoleName(12));
        assertNull(service.currentRoleName(13));
    }

    private void nothingChanged() {
        verify(repo, never()).assignUserRole(anyInt(), anyInt());
        assertEquals(List.of(), refreshed);
        verify(auditLog, never()).pluginAssignment(anyInt(), any(), any(), any());
    }

    private static Role role(int id, String name) {
        Role role = new Role();
        role.setId(id);
        role.setName(name);
        role.setPermissions(new HashSet<>());
        role.setChannelIds(new HashSet<>());
        return role;
    }
}
