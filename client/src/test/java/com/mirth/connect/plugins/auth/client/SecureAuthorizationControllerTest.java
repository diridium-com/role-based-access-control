// SPDX-FileCopyrightText: Copyright 2025-2026 Diridium Technologies Inc.
// SPDX-License-Identifier: MPL-2.0

package com.mirth.connect.plugins.auth.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import com.diridium.rbac.RbacServletInterface;
import com.diridium.rbac.RbacSettingsPanel;
import com.diridium.rbac.Role;
import com.mirth.connect.client.core.ClientException;
import com.mirth.connect.client.core.TaskConstants;

import org.junit.jupiter.api.Test;

/**
 * Tests for client-side task gating. The {@code loadPermissions} path
 * touches {@code PlatformUI.MIRTH_FRAME} which requires the OIE client UI
 * to be running, so these tests bypass {@code initialize()} and seed
 * {@code userPermissions} directly via reflection.
 */
class SecureAuthorizationControllerTest {

    @Test
    void checkTask_unknownTaskName_returnsTrue() throws Exception {
        // Server enforces the real decision; the client allows unmapped tasks through.
        SecureAuthorizationController c = withPermissions(Set.of());
        assertTrue(c.checkTask("any-group", "totallyUnknownTask"));
    }

    @Test
    void checkTask_permissionsNull_failsClosed() throws Exception {
        // Simulates "loadPermissions threw, userPermissions stayed null".
        // The client must deny rather than allow.
        SecureAuthorizationController c = new SecureAuthorizationController();
        setField(c, "loaded", true);
        // userPermissions stays null
        assertFalse(c.checkTask("group", TaskConstants.VIEW_CHANNEL));
    }

    @Test
    void checkTask_grantedPermission_allowsTask() throws Exception {
        SecureAuthorizationController c = withPermissions(Set.of("viewChannels"));
        assertTrue(c.checkTask("group", TaskConstants.VIEW_CHANNEL));
    }

    @Test
    void checkTask_missingPermission_deniesTask() throws Exception {
        SecureAuthorizationController c = withPermissions(Set.of("viewDashboard"));
        assertFalse(c.checkTask("group", TaskConstants.VIEW_CHANNEL));
    }

    @Test
    void checkTask_settingsRefresh_resolvesByGroup() throws Exception {
        // SETTINGS_REFRESH is shared across many settings panels; the group-specific
        // mapping picks the right permission per panel.
        SecureAuthorizationController granted = withPermissions(Set.of("viewServerSettings"));
        assertTrue(granted.checkTask(TaskConstants.SETTINGS_SERVER_KEY, TaskConstants.SETTINGS_REFRESH));

        SecureAuthorizationController denied = withPermissions(Set.of());
        assertFalse(denied.checkTask(TaskConstants.SETTINGS_SERVER_KEY, TaskConstants.SETTINGS_REFRESH));
    }

    @Test
    void checkTask_dataPrunerGrantsDoNotImplyChannelControlOrOtherSettingsAccess() throws Exception {
        String group = TaskConstants.SETTINGS_KEY_PREFIX + "Data Pruner";
        for (String permission : Set.of("View Settings", "Save Settings", "Start / Stop",
                "startStopChannels", "viewServerSettings", "editServerSettings")) {
            SecureAuthorizationController c = withPermissions(Set.of(permission));
            for (String[] task : new String[][] {
                    { "doRefresh", "View Settings" }, { "doSave", "Save Settings" },
                    { "doStart", "Start / Stop" }, { "doStop", "Start / Stop" }
            }) {
                org.junit.jupiter.api.Assertions.assertEquals(permission.equals(task[1]),
                        c.checkTask(group, task[0]), permission + ": " + task[0]);
            }
            for (String task : new String[] { "doStart", "doStop" }) {
                org.junit.jupiter.api.Assertions.assertEquals(permission.equals("startStopChannels"),
                        c.checkTask("dashboard", task), permission + ": dashboard/" + task);
            }
        }
    }

    @Test
    void checkTask_rbacSettingsPanel_requiresViewRoles() throws Exception {
        String rbacKey = TaskConstants.SETTINGS_KEY_PREFIX + RbacServletInterface.PLUGIN_NAME;

        SecureAuthorizationController granted = withPermissions(Set.of(RbacServletInterface.PERMISSION_VIEW));
        assertTrue(granted.checkTask(rbacKey, TaskConstants.SETTINGS_REFRESH));

        SecureAuthorizationController denied = withPermissions(Set.of());
        assertFalse(denied.checkTask(rbacKey, TaskConstants.SETTINGS_REFRESH));
    }

    @Test
    void checkTask_rbacSettingsSave_requiresManageRoles() throws Exception {
        String rbacKey = TaskConstants.SETTINGS_KEY_PREFIX + RbacServletInterface.PLUGIN_NAME;

        SecureAuthorizationController granted = withPermissions(Set.of(RbacServletInterface.PERMISSION_MANAGE));
        assertTrue(granted.checkTask(rbacKey, TaskConstants.SETTINGS_SAVE));

        SecureAuthorizationController denied = withPermissions(Set.of(RbacServletInterface.PERMISSION_VIEW));
        assertFalse(denied.checkTask(rbacKey, TaskConstants.SETTINGS_SAVE));
    }

    @Test
    void checkTask_channelManagement() throws Exception {
        SecureAuthorizationController c = withPermissions(Set.of("manageChannels"));
        assertTrue(c.checkTask("group", TaskConstants.CHANNEL_NEW_CHANNEL));
        assertTrue(c.checkTask("group", TaskConstants.CHANNEL_DELETE_CHANNEL));
        assertTrue(c.checkTask("group", TaskConstants.CHANNEL_EDIT_SAVE));
    }

    @Test
    void checkTask_viewChannels_opensTheEditorsButChangesNothing() throws Exception {
        SecureAuthorizationController c = withPermissions(Set.of("viewChannels"));
        assertTrue(c.checkTask(TaskConstants.CHANNEL_KEY, TaskConstants.CHANNEL_EDIT));
        assertTrue(c.checkTask(TaskConstants.CHANNEL_EDIT_KEY, TaskConstants.CHANNEL_EDIT_FILTER));
        assertTrue(c.checkTask(TaskConstants.CHANNEL_EDIT_KEY, TaskConstants.CHANNEL_EDIT_TRANSFORMER));
        assertTrue(c.checkTask(TaskConstants.CHANNEL_EDIT_KEY, TaskConstants.CHANNEL_EDIT_RESPONSE_TRANSFORMER));

        assertFalse(c.checkTask(TaskConstants.CHANNEL_EDIT_KEY, TaskConstants.CHANNEL_EDIT_SAVE));
        assertFalse(c.checkTask(TaskConstants.CHANNEL_EDIT_KEY, TaskConstants.CHANNEL_EDIT_VALIDATE));
        assertFalse(c.checkTask(TaskConstants.CHANNEL_EDIT_KEY, TaskConstants.CHANNEL_EDIT_VALIDATE_SCRIPT));
        assertFalse(c.checkTask(TaskConstants.CHANNEL_EDIT_KEY, TaskConstants.CHANNEL_EDIT_NEW_DESTINATION));
        assertFalse(c.checkTask(TaskConstants.CHANNEL_EDIT_KEY, TaskConstants.CHANNEL_EDIT_DELETE_DESTINATION));
        assertFalse(c.checkTask(TaskConstants.CHANNEL_EDIT_KEY, TaskConstants.CHANNEL_EDIT_IMPORT_CONNECTOR));
        assertFalse(c.checkTask(TaskConstants.CHANNEL_KEY, TaskConstants.CHANNEL_NEW_CHANNEL));
        assertFalse(c.checkTask(TaskConstants.CHANNEL_KEY, TaskConstants.CHANNEL_DELETE_CHANNEL));
    }

    @Test
    void checkTask_userManagement() throws Exception {
        SecureAuthorizationController c = withPermissions(Set.of("manageUsers"));
        assertTrue(c.checkTask("group", TaskConstants.USER_NEW));
        assertTrue(c.checkTask("group", TaskConstants.USER_EDIT));
        assertTrue(c.checkTask("group", TaskConstants.USER_DELETE));
    }

    @Test
    void checkTask_messageProcessing_requiresProcessMessages() throws Exception {
        SecureAuthorizationController c = withPermissions(Set.of("processMessages"));
        assertTrue(c.checkTask("group", TaskConstants.DASHBOARD_SEND_MESSAGE));
        assertTrue(c.checkTask("group", TaskConstants.MESSAGE_SEND));
    }

    @Test
    void checkTask_channelStartStop_requiresStartStopChannels() throws Exception {
        SecureAuthorizationController c = withPermissions(Set.of("startStopChannels"));
        assertTrue(c.checkTask("group", TaskConstants.DASHBOARD_START));
        assertTrue(c.checkTask("group", TaskConstants.DASHBOARD_STOP));
        assertTrue(c.checkTask("group", TaskConstants.DASHBOARD_HALT));
        assertTrue(c.checkTask("group", TaskConstants.DASHBOARD_PAUSE));
    }

    @Test
    void checkTask_deployUndeploy_requiresDeployUndeployChannels() throws Exception {
        SecureAuthorizationController c = withPermissions(Set.of("deployUndeployChannels"));
        assertTrue(c.checkTask("group", TaskConstants.CHANNEL_DEPLOY));
        assertTrue(c.checkTask("group", TaskConstants.DASHBOARD_UNDEPLOY));
    }

    @Test
    void checkTask_viewExtensions_requiresManageExtensions() throws Exception {
        SecureAuthorizationController c = withPermissions(Set.of("manageExtensions"));
        assertTrue(c.checkTask("group", TaskConstants.VIEW_EXTENSIONS));
        assertTrue(c.checkTask("group", TaskConstants.EXTENSIONS_UNINSTALL));
    }

    @Test
    void checkTask_channelGroupWrites_requireManageChannels() throws Exception {
        // Engine gates updateChannelGroups (which covers all group create/update/delete)
        // on Permissions.CHANNELS_MANAGE. viewChannelGroups alone must NOT enable
        // these UI actions, otherwise the user clicks Save and the server 403s.
        SecureAuthorizationController viewOnly = withPermissions(Set.of("viewChannelGroups"));
        assertFalse(viewOnly.checkTask("group", TaskConstants.CHANNEL_GROUP_SAVE));
        assertFalse(viewOnly.checkTask("group", TaskConstants.CHANNEL_GROUP_NEW_GROUP));
        assertFalse(viewOnly.checkTask("group", TaskConstants.CHANNEL_GROUP_ASSIGN_CHANNEL));
        assertFalse(viewOnly.checkTask("group", TaskConstants.CHANNEL_GROUP_EDIT_DETAILS));
        assertFalse(viewOnly.checkTask("group", TaskConstants.CHANNEL_GROUP_IMPORT_GROUP));
        assertFalse(viewOnly.checkTask("group", TaskConstants.CHANNEL_GROUP_DELETE_GROUP));

        SecureAuthorizationController manager = withPermissions(Set.of("manageChannels"));
        assertTrue(manager.checkTask("group", TaskConstants.CHANNEL_GROUP_SAVE));
        assertTrue(manager.checkTask("group", TaskConstants.CHANNEL_GROUP_NEW_GROUP));
        assertTrue(manager.checkTask("group", TaskConstants.CHANNEL_GROUP_ASSIGN_CHANNEL));
        assertTrue(manager.checkTask("group", TaskConstants.CHANNEL_GROUP_EDIT_DETAILS));
        assertTrue(manager.checkTask("group", TaskConstants.CHANNEL_GROUP_IMPORT_GROUP));
        assertTrue(manager.checkTask("group", TaskConstants.CHANNEL_GROUP_DELETE_GROUP));
    }

    @Test
    void checkTask_filteredMessageOps_useResultsPermissions() throws Exception {
        // Engine gates the bulk-by-filter variants on different permissions than
        // single-message variants: removeMessages (filtered) → MESSAGES_REMOVE_RESULTS
        // ("removeResults"), reprocessMessages (filtered) → MESSAGES_REPROCESS_RESULTS
        // ("reprocessResults"). A user with only removeMessages/reprocessMessages
        // cannot fire the filtered actions.
        SecureAuthorizationController singleOnly = withPermissions(Set.of("removeMessages", "reprocessMessages"));
        assertFalse(singleOnly.checkTask("group", TaskConstants.MESSAGE_REMOVE_FILTERED));
        assertFalse(singleOnly.checkTask("group", TaskConstants.MESSAGE_REPROCESS_FILTERED));

        SecureAuthorizationController bulkOnly = withPermissions(Set.of("removeResults", "reprocessResults"));
        assertTrue(bulkOnly.checkTask("group", TaskConstants.MESSAGE_REMOVE_FILTERED));
        assertTrue(bulkOnly.checkTask("group", TaskConstants.MESSAGE_REPROCESS_FILTERED));
        // Single-message variants must still require their own permission.
        assertFalse(bulkOnly.checkTask("group", TaskConstants.MESSAGE_REMOVE));
        assertFalse(bulkOnly.checkTask("group", TaskConstants.MESSAGE_REPROCESS));
    }

    @Test
    void checkTask_channelGroupExports_requireViewChannelGroups() throws Exception {
        // Reads/exports stay at viewChannelGroups — the engine doesn't gate those on manage.
        SecureAuthorizationController c = withPermissions(Set.of("viewChannelGroups"));
        assertTrue(c.checkTask("group", TaskConstants.CHANNEL_GROUP_EXPORT_ALL_GROUPS));
        assertTrue(c.checkTask("group", TaskConstants.CHANNEL_GROUP_EXPORT_GROUP));

        SecureAuthorizationController denied = withPermissions(Set.of("manageChannels"));
        // manageChannels alone (without viewChannelGroups) should NOT enable exports.
        assertFalse(denied.checkTask("group", TaskConstants.CHANNEL_GROUP_EXPORT_ALL_GROUPS));
        assertFalse(denied.checkTask("group", TaskConstants.CHANNEL_GROUP_EXPORT_GROUP));
    }

    // ========== Extension task permission merging ==========

    @Test
    void mergeExtensionTaskPermissions_addsBareTaskToTaskNameMap() throws Exception {
        SecureAuthorizationController c = withPermissions(Set.of("viewChannels"));
        c.mergeExtensionTaskPermissions(java.util.Map.of("viewChannelHistory", "viewChannels"));
        // Now a plugin-supplied task name is recognized and gated
        assertTrue(c.checkTask("anyGroup", "viewChannelHistory"));
    }

    @Test
    void mergeExtensionTaskPermissions_deniesWhenUserLacksPermission() throws Exception {
        SecureAuthorizationController c = withPermissions(Set.of("viewDashboard"));
        c.mergeExtensionTaskPermissions(java.util.Map.of("viewChannelHistory", "viewChannels"));
        // viewChannels not granted → plugin task is denied
        assertFalse(c.checkTask("anyGroup", "viewChannelHistory"));
    }

    @Test
    void mergeExtensionTaskPermissions_groupPrefixedKey_goesToGroupMap() throws Exception {
        // "settings_FooPlugin/doRefresh" should be a group-specific mapping
        SecureAuthorizationController c = withPermissions(Set.of("viewServerSettings"));
        c.mergeExtensionTaskPermissions(java.util.Map.of(
                "settings_FooPlugin/doRefresh", "viewServerSettings"));
        assertTrue(c.checkTask("settings_FooPlugin", "doRefresh"));
        // A different group with same task name remains unaffected (bare task map empty for this name)
        // since the entry was group-specific, checkTask("otherGroup", "doRefresh") would fall through
        // to the bare map (no entry) then to "unknown task → allow"
        assertTrue(c.checkTask("otherGroup", "doRefresh"));
    }

    @Test
    void mergeExtensionTaskPermissions_hardcodedEntryWins() throws Exception {
        // Hardcoded: VIEW_CHANNEL → "viewChannels"
        // Try to override via extension: VIEW_CHANNEL → "viewDashboard"
        SecureAuthorizationController c = withPermissions(Set.of("viewChannels"));
        c.mergeExtensionTaskPermissions(java.util.Map.of(TaskConstants.VIEW_CHANNEL, "viewDashboard"));
        // Hardcoded entry should still apply (user has viewChannels → allowed)
        assertTrue(c.checkTask("group", TaskConstants.VIEW_CHANNEL));

        SecureAuthorizationController denied = withPermissions(Set.of("viewDashboard"));
        denied.mergeExtensionTaskPermissions(java.util.Map.of(TaskConstants.VIEW_CHANNEL, "viewDashboard"));
        // If the override had taken effect, viewDashboard would be enough — but it won't,
        // because hardcoded says viewChannels is required.
        assertFalse(denied.checkTask("group", TaskConstants.VIEW_CHANNEL));
    }

    @Test
    void mergeExtensionTaskPermissions_nullOrEmpty_isNoop() throws Exception {
        SecureAuthorizationController c = withPermissions(Set.of());
        c.mergeExtensionTaskPermissions(null);
        c.mergeExtensionTaskPermissions(java.util.Map.of());
        // Still allows unknown tasks (no merge happened)
        assertTrue(c.checkTask("any", "unrecognized-task"));
    }

    // ========== Admin-only tasks (Export Roles, Import Roles, Orphaned Permissions) ==========

    private static final String RBAC_GROUP = TaskConstants.SETTINGS_KEY_PREFIX + "Role-Based Access Control";

    @Test
    void checkTask_theAdminOnlyTasks_followTheAdminFlag() throws Exception {
        SecureAuthorizationController admin = withPermissions(Set.of(RbacServletInterface.PERMISSION_VIEW));
        setField(admin, "adminRole", true);
        assertTrue(admin.checkTask(RBAC_GROUP, "doExportRoles"));
        assertTrue(admin.checkTask(RBAC_GROUP, "doImportRoles"));
        assertTrue(admin.checkTask(RBAC_GROUP, "doShowOrphanedPermissions"));

        // Holding every permission (View and Manage Roles) is not the admin role.
        SecureAuthorizationController notAdmin = withPermissions(
                Set.of(RbacServletInterface.PERMISSION_VIEW, RbacServletInterface.PERMISSION_MANAGE));
        assertFalse(notAdmin.checkTask(RBAC_GROUP, "doExportRoles"));
        assertFalse(notAdmin.checkTask(RBAC_GROUP, "doImportRoles"));
        assertFalse(notAdmin.checkTask(RBAC_GROUP, "doShowOrphanedPermissions"));
    }

    @Test
    void everyTaskThePanelAdds_besidesRefreshAndSave_isAdminOnly() throws Exception {
        // A task the panel adds under a name the controller doesn't list would be "unknown task, allow" and show to
        // every View Roles holder.
        SecureAuthorizationController notAdmin = withPermissions(
                Set.of(RbacServletInterface.PERMISSION_VIEW, RbacServletInterface.PERMISSION_MANAGE));
        List<String> tasks = new ArrayList<>();
        for (Method m : RbacSettingsPanel.class.getDeclaredMethods()) {
            if (java.lang.reflect.Modifier.isPublic(m.getModifiers()) && m.getName().startsWith("do")
                    && m.getParameterCount() == 0 && !m.getName().equals("doRefresh") && !m.getName().equals("doSave")) {
                tasks.add(m.getName());
            }
        }
        assertEquals(3, tasks.size(), tasks.toString());
        for (String task : tasks) {
            assertFalse(notAdmin.checkTask(RBAC_GROUP, task), task);
        }
    }

    @Test
    void checkTask_adminOnlyTasks_areOnlyTheRbacGroups() throws Exception {
        SecureAuthorizationController notAdmin = withPermissions(Set.of());
        // Same task names in another group fall through to "unknown task, allow".
        assertTrue(notAdmin.checkTask("settings_Other Plugin", "doExportRoles"));
        // The panel's other tasks are unchanged.
        assertFalse(notAdmin.checkTask(RBAC_GROUP, TaskConstants.SETTINGS_REFRESH));
    }

    @Test
    void checkTask_adminFlagDoesNotOverrideFailClosed() throws Exception {
        SecureAuthorizationController c = new SecureAuthorizationController();
        setField(c, "adminRole", true);
        setField(c, "loaded", true);
        // permissions never loaded
        assertFalse(c.checkTask(RBAC_GROUP, "doExportRoles"));
    }

    @Test
    void loadAdminFlag_adminRole_true() {
        Role admin = new Role();
        admin.setAdmin(true);
        AtomicInteger askedFor = new AtomicInteger(-1);
        assertTrue(new SecureAuthorizationController().loadAdminFlag(
                Set.of(RbacServletInterface.PERMISSION_VIEW), rbacReturning(admin, askedFor), () -> 7));
        org.junit.jupiter.api.Assertions.assertEquals(7, askedFor.get());
    }

    @Test
    void loadAdminFlag_nonAdminOrNoRole_false() {
        Set<String> view = Set.of(RbacServletInterface.PERMISSION_VIEW);
        assertFalse(new SecureAuthorizationController().loadAdminFlag(
                view, rbacReturning(new Role(), new AtomicInteger()), () -> 2));
        assertFalse(new SecureAuthorizationController().loadAdminFlag(
                view, rbacReturning(null, new AtomicInteger()), () -> 2));
    }

    @Test
    void loadAdminFlag_withoutViewRoles_doesNotCallTheServer() {
        AtomicInteger calls = new AtomicInteger();
        RbacServletInterface rbac = (RbacServletInterface) Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[] {RbacServletInterface.class},
                (proxy, method, args) -> {
                    calls.incrementAndGet();
                    return null;
                });
        SecureAuthorizationController c = new SecureAuthorizationController();
        assertFalse(c.loadAdminFlag(Set.of("viewChannels"), rbac, () -> {
            calls.incrementAndGet();
            return 1;
        }));
        assertFalse(c.loadAdminFlag(null, rbac, () -> 1));
        org.junit.jupiter.api.Assertions.assertEquals(0, calls.get());
    }

    @Test
    void loadAdminFlag_getUserRoleFails_unknownAndNoException() {
        RbacServletInterface rbac = (RbacServletInterface) Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[] {RbacServletInterface.class},
                (proxy, method, args) -> {
                    throw new ClientException("Method failed: HTTP/1.1 404 Not Found");
                });
        assertNull(new SecureAuthorizationController().loadAdminFlag(
                Set.of(RbacServletInterface.PERMISSION_VIEW), rbac, () -> 1));
    }

    @Test
    void loadAdminFlag_currentUserLookupFails_unknown() {
        assertNull(new SecureAuthorizationController().loadAdminFlag(
                Set.of(RbacServletInterface.PERMISSION_VIEW),
                rbacReturning(new Role(), new AtomicInteger()),
                () -> {
                    throw new ClientException("no current user");
                }));
    }

    @Test
    void failedAdminLookup_isRetriedByTheNextAdminOnlyCheckTask_atMostOncePerInterval() throws Exception {
        AtomicInteger lookups = new AtomicInteger();
        Role admin = new Role();
        admin.setAdmin(true);
        SecureAuthorizationController c = new SecureAuthorizationController();
        c.servlet = () -> rbac(method -> {
            switch (method) {
                case "getMyPermissions":
                    return Set.of(RbacServletInterface.PERMISSION_VIEW);
                case "getExtensionTaskPermissions":
                    return Map.of();
                case "getUserRole":
                    if (lookups.incrementAndGet() <= 2) {
                        throw new ClientException("Method failed: HTTP/1.1 502 Bad Gateway");
                    }
                    return admin;
                default:
                    throw new UnsupportedOperationException(method);
            }
        });
        c.currentUserId = () -> 1;
        c.initialize();
        assertEquals(1, lookups.get());
        assertTrue(c.checkTask(RBAC_GROUP, TaskConstants.SETTINGS_REFRESH), "the permissions still loaded");
        assertFalse(c.checkTask(RBAC_GROUP, "doExportRoles"), "unknown answers false");
        assertEquals(1, lookups.get(), "no retry inside the interval");

        setField(c, "lastAdminAttemptMs", 0L);
        assertTrue(c.checkTask(RBAC_GROUP, TaskConstants.SETTINGS_REFRESH));
        assertEquals(1, lookups.get(), "only an admin-only task retries");
        assertFalse(c.checkTask(RBAC_GROUP, "doImportRoles"), "the retry failed too");
        assertEquals(2, lookups.get());
        assertFalse(c.checkTask(RBAC_GROUP, "doImportRoles"));
        assertEquals(2, lookups.get(), "and waits another interval");

        setField(c, "lastAdminAttemptMs", 0L);
        assertTrue(c.checkTask(RBAC_GROUP, "doImportRoles"), "the retry succeeded");
        assertEquals(3, lookups.get());
        setField(c, "lastAdminAttemptMs", 0L);
        assertTrue(c.checkTask(RBAC_GROUP, "doExportRoles"));
        assertEquals(3, lookups.get(), "known now: no more lookups");
    }

    @Test
    void loadPermissions_publishesThePermissionsAfterTheMapsAndTheAdminFlag() throws Exception {
        Role admin = new Role();
        admin.setAdmin(true);
        SecureAuthorizationController c = new SecureAuthorizationController();
        List<Boolean> answeredDuringTheLookup = new ArrayList<>();
        c.servlet = () -> rbac(method -> {
            switch (method) {
                case "getMyPermissions":
                    return Set.of(RbacServletInterface.PERMISSION_VIEW, "viewChannels");
                case "getExtensionTaskPermissions":
                    return Map.of("settings_Foo Plugin/doRefresh", "viewServerSettings");
                case "getUserRole":
                    answeredDuringTheLookup.add(c.checkTask("group", TaskConstants.VIEW_CHANNEL));
                    return admin;
                default:
                    throw new UnsupportedOperationException(method);
            }
        });
        c.currentUserId = () -> 1;
        c.initialize();
        assertEquals(List.of(false), answeredDuringTheLookup,
                "while the admin lookup runs nothing is published yet, so checkTask still fails closed");
        assertTrue(c.checkTask("group", TaskConstants.VIEW_CHANNEL));
        assertTrue(c.checkTask(RBAC_GROUP, "doExportRoles"));
        assertFalse(c.checkTask("settings_Foo Plugin", "doRefresh"), "the extension map was merged");
    }

    @Test
    void aLoadStartedWhileOneRuns_returnsAtOnce_andTheFirstLoadFinishes() {
        SecureAuthorizationController c = new SecureAuthorizationController();
        AtomicInteger loads = new AtomicInteger();
        c.servlet = () -> rbac(method -> {
            switch (method) {
                case "getMyPermissions":
                    if (loads.incrementAndGet() == 1) {
                        c.initialize(); // a second load, arriving while this one runs
                    }
                    return Set.of("viewChannels");
                case "getExtensionTaskPermissions":
                    return Map.of();
                default:
                    throw new UnsupportedOperationException(method);
            }
        });
        c.currentUserId = () -> 1;
        c.initialize();
        assertEquals(1, loads.get(), "the load that arrived meanwhile sent no second request");
        assertTrue(c.checkTask("group", TaskConstants.VIEW_CHANNEL));
    }

    // ========== Helpers ==========

    /** Answers a call by the method's name; a stand-in for the RBAC servlet. */
    @FunctionalInterface
    private interface Answer {
        Object answer(String method) throws Exception;
    }

    private RbacServletInterface rbac(Answer answer) {
        return (RbacServletInterface) Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[] {RbacServletInterface.class},
                (proxy, method, args) -> answer.answer(method.getName()));
    }

    private RbacServletInterface rbacReturning(Role role, AtomicInteger askedFor) {
        return (RbacServletInterface) Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[] {RbacServletInterface.class},
                (proxy, method, args) -> {
                    if (method.getName().equals("getUserRole")) {
                        askedFor.set((Integer) args[0]);
                        return role;
                    }
                    throw new UnsupportedOperationException(method.getName());
                });
    }

    private SecureAuthorizationController withPermissions(Set<String> perms) throws Exception {
        SecureAuthorizationController c = new SecureAuthorizationController();
        setField(c, "userPermissions", perms);
        setField(c, "loaded", true);
        return c;
    }

    private void setField(Object target, String name, Object value) throws Exception {
        Field f = target.getClass().getDeclaredField(name);
        f.setAccessible(true);
        f.set(target, value);
    }
}
