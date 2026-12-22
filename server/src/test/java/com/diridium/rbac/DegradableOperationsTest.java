// SPDX-FileCopyrightText: Copyright 2026 Diridium Technologies Inc.
// SPDX-License-Identifier: MPL-2.0

package com.diridium.rbac;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.File;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.jar.JarFile;

import com.mirth.connect.server.api.DontCheckAuthorized;
import com.mirth.connect.server.api.servlets.ChannelServlet;

import org.junit.jupiter.api.Test;

/**
 * The engine marks a servlet method {@code @DontCheckAuthorized} when it doesn't check authorization before calling it.
 * Most of these methods ask the authorization controller themselves. Some of those return less when refused, and rbac has to answer {@code false} for them instead of throwing
 * a 403 ({@code DEGRADABLE_OPERATIONS}). The annotation doesn't say which ones do, so a person has to read each new
 * one. This test compares the names of the engine's public marked methods with the names read so far, so an
 * engine version that adds or removes a name fails the build. A new overload of a known name isn't noticed.
 */
class DegradableOperationsTest {

    /** Marked methods that don't return less when refused, or that are {@code getChannels} under another method name. */
    private static final Set<String> NOT_IN_THE_LIST = Set.of(
            "getChannelsPost",
            "getVersion", "getStatus",
            "installExtension", "getPluginProperties", "setPluginProperties",
            "auditAccessedPHIMessage", "auditQueriedPHIMessage", "auditExportMessages", "auditExportMessagesSuccess",
            "login", "logout", "inactivityLogout");

    @Test
    void theEnginesSelfCheckingMethodsAreTheOnesReviewed() throws Exception {
        Set<String> reviewed = new TreeSet<>(NOT_IN_THE_LIST);
        reviewed.addAll(degradableOperations());
        assertEquals(reviewed, engineMethods(),
                "the engine's @DontCheckAuthorized methods changed; read each new one and decide whether it belongs in "
                        + "RbacAuthorizationController.DEGRADABLE_OPERATIONS");
    }

    @SuppressWarnings("unchecked")
    private static Set<String> degradableOperations() throws Exception {
        Field field = RbacAuthorizationController.class.getDeclaredField("DEGRADABLE_OPERATIONS");
        field.setAccessible(true);
        return (Set<String>) field.get(null);
    }

    private static Set<String> engineMethods() throws Exception {
        String folder = ChannelServlet.class.getPackageName().replace('.', '/') + "/";
        File jar = new File(ChannelServlet.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        List<String> classes;
        try (JarFile file = new JarFile(jar)) {
            classes = file.stream().map(e -> e.getName())
                    .filter(n -> n.startsWith(folder) && n.endsWith("Servlet.class"))
                    .map(n -> n.substring(0, n.length() - ".class".length()).replace('/', '.'))
                    .toList();
        }
        Set<String> marked = new TreeSet<>();
        for (String name : classes) {
            for (Method method : Class.forName(name, false, ChannelServlet.class.getClassLoader()).getDeclaredMethods()) {
                if (Modifier.isPublic(method.getModifiers()) && method.isAnnotationPresent(DontCheckAuthorized.class)) {
                    marked.add(method.getName());
                }
            }
        }
        return marked;
    }
}
