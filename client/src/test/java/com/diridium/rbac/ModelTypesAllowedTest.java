// SPDX-FileCopyrightText: Copyright 2026 Diridium Technologies Inc.
// SPDX-License-Identifier: MPL-2.0

package com.diridium.rbac;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

/**
 * The client has to whitelist rbac's model classes with XStream in two places: when the plugin is constructed, and
 * before the authorization controller reads a {@link Role}, which happens earlier. A Role read before the whitelist
 * stays refused for the rest of the session.
 */
class ModelTypesAllowedTest {

    @Test
    void thePluginConstructorWhitelistsTheModelClasses() throws IOException {
        String plugin = "src/main/java/com/diridium/rbac/RbacClientPlugin.java";
        String constructor = after(plugin, "public RbacClientPlugin(String name) {");
        assertTrue(statement("allowModelTypes();").matcher(constructor.substring(0, constructor.indexOf("\n    }"))).find(),
                "the RbacClientPlugin constructor has to call allowModelTypes()");
        String body = after(plugin, "public static void allowModelTypes() {").strip();
        assertTrue(body.startsWith("ObjectXMLSerializer.getInstance().allowTypes("),
                "allowModelTypes() has to call ObjectXMLSerializer.getInstance().allowTypes(...)");
        assertTrue(body.substring(0, body.indexOf(';')).contains("Role.class.getPackage().getName() + \".**\""),
                "allowModelTypes() has to whitelist the whole com.diridium.rbac package");
    }

    @Test
    void theControllerWhitelistsThemBeforeItReadsARole() throws IOException {
        String body = after("src/main/java/com/mirth/connect/plugins/auth/client/SecureAuthorizationController.java",
                "private void loadPermissions() {");
        body = body.substring(0, body.indexOf("\n    }"));
        int lookup = body.indexOf("loadAdminFlag(");
        assertTrue(lookup >= 0, "loadPermissions() no longer calls loadAdminFlag, which reads the Role; update this test");
        Matcher allow = statement("RbacClientPlugin.allowModelTypes();").matcher(body);
        assertTrue(allow.find() && allow.start() < lookup,
                "loadPermissions() has to call RbacClientPlugin.allowModelTypes() before loadAdminFlag, which reads a Role");
    }

    /** The call as a statement of its own, so one that is commented out doesn't count. */
    private static Pattern statement(String call) {
        return Pattern.compile("(?m)^\\s*" + Pattern.quote(call));
    }

    private static String after(String file, String declaration) throws IOException {
        String source = Files.readString(Path.of(file));
        int at = source.indexOf(declaration);
        assertTrue(at >= 0, declaration + " not found in " + file);
        return source.substring(at + declaration.length());
    }
}
