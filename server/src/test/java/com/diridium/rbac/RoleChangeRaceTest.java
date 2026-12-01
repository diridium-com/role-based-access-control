// SPDX-FileCopyrightText: Copyright 2026 Diridium Technologies Inc.
// SPDX-License-Identifier: MPL-2.0

package com.diridium.rbac;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.mirth.connect.client.core.api.MirthApiException;

/**
 * Two role changes that each move one of the last two admins off the admin role, started at the same moment, run
 * one at a time: one goes through and the other is refused, so one admin is left. The repository stand-in holds each admin
 * count until both changes have counted or half a second has passed, so without the lock both see two admins and
 * both write.
 */
class RoleChangeRaceTest {

    private static final int ADMIN_ROLE_ID = 1;
    private static final int VIEWER_ROLE_ID = 7;

    private final Map<Integer, Integer> assignments = new ConcurrentHashMap<>();
    private final CountDownLatch bothCounted = new CountDownLatch(2);
    private RbacRepository repo;
    private ExecutorService pool;

    @BeforeEach
    void setUp() {
        assignments.put(1, ADMIN_ROLE_ID);
        assignments.put(2, ADMIN_ROLE_ID);
        repo = mock(RbacRepository.class);
        when(repo.getAdminRoleId()).thenReturn(ADMIN_ROLE_ID);
        when(repo.getRoleById(ADMIN_ROLE_ID)).thenReturn(role(ADMIN_ROLE_ID, "Administrator"));
        when(repo.getRoleById(VIEWER_ROLE_ID)).thenReturn(role(VIEWER_ROLE_ID, "Viewer"));
        when(repo.findRoleIdByName("Viewer")).thenReturn(VIEWER_ROLE_ID);
        when(repo.getUserRoleId(anyInt())).thenAnswer(call -> assignments.get(call.getArgument(0, Integer.class)));
        when(repo.countUsersByRoleId(anyInt())).thenAnswer(call -> {
            int roleId = call.getArgument(0, Integer.class);
            int count = (int) assignments.values().stream().filter(r -> r == roleId).count();
            bothCounted.countDown();
            bothCounted.await(500, TimeUnit.MILLISECONDS);
            return count;
        });
        doAnswer(call -> assignments.put(call.getArgument(0, Integer.class), call.getArgument(1, Integer.class)))
                .when(repo).assignUserRole(anyInt(), anyInt());
        pool = Executors.newFixedThreadPool(2);
    }

    @AfterEach
    void tearDown() {
        pool.shutdownNow();
    }

    @Test
    void twoSignInsDemotingTheLastTwoAdmins_leaveOneAdmin() throws Exception {
        UserRolesService userRoles = userRoles();
        List<String> outcomes = run(() -> userRoles.assign(1, "Viewer", "plugin A"),
                () -> userRoles.assign(2, "Viewer", "plugin B"));
        assertEquals(Set.of(UserRoles.ASSIGNED, UserRoles.LAST_ADMIN), new HashSet<>(outcomes), outcomes.toString());
        assertEquals(1, admins());
    }

    @Test
    void aSignInAndTheAdministratorsAssignRole_runOneAtATimeToo() throws Exception {
        UserRolesService userRoles = userRoles();
        RoleService roleService = new RoleService(repo, new AdminRoleGuard(repo, Set::of), mock(RbacAuditLog.class),
                () -> { }, id -> true);
        List<String> outcomes = run(() -> userRoles.assign(1, "Viewer", "plugin A"), () -> {
            try {
                roleService.assignUserRole(2, VIEWER_ROLE_ID);
                return UserRoles.ASSIGNED;
            } catch (MirthApiException refused) {
                return "REFUSED";
            }
        });
        assertEquals(1, admins(), outcomes.toString());
        assertEquals(1, outcomes.stream().filter(UserRoles.ASSIGNED::equals).count(), outcomes.toString());
    }

    @Test
    void aSignInAndTheAdministratorsRemoveRole_runOneAtATimeToo() throws Exception {
        UserRolesService userRoles = userRoles();
        RoleService roleService = new RoleService(repo, new AdminRoleGuard(repo, Set::of), mock(RbacAuditLog.class),
                () -> { }, id -> true);
        doAnswer(call -> assignments.remove(call.getArgument(0, Integer.class))).when(repo).removeUserRole(anyInt());
        List<String> outcomes = run(() -> userRoles.assign(1, "Viewer", "plugin A"), () -> {
            try {
                roleService.removeUserRole(2);
                return "REMOVED";
            } catch (MirthApiException refused) {
                return "REFUSED";
            }
        });
        assertEquals(1, admins(), outcomes.toString());
    }

    private UserRolesService userRoles() {
        return new UserRolesService(repo, new AdminRoleGuard(repo, Set::of), mock(RbacAuditLog.class), id -> { },
                id -> "user" + id, id -> true);
    }

    private List<String> run(Callable<String> first, Callable<String> second) throws Exception {
        Future<String> a = pool.submit(first);
        Future<String> b = pool.submit(second);
        List<String> outcomes = new ArrayList<>();
        outcomes.add(a.get(10, TimeUnit.SECONDS));
        outcomes.add(b.get(10, TimeUnit.SECONDS));
        return outcomes;
    }

    private long admins() {
        return assignments.values().stream().filter(r -> r == ADMIN_ROLE_ID).count();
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
