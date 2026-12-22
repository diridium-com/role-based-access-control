// SPDX-FileCopyrightText: Copyright 2026 Diridium Technologies Inc.
// SPDX-License-Identifier: MPL-2.0

package com.diridium.rbac;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;

/**
 * The server has to whitelist rbac's model classes with XStream before anything else in {@code start()}, or every
 * REST call that carries one fails with {@code ForbiddenClassException}. {@link RoleSerializationTest} checks that
 * a wildcard for the package covers the classes; this test checks that {@code start()} passes that wildcard. The client
 * module has its own.
 */
class ModelTypesAllowedTest {

    @Test
    void startWhitelistsTheModelClassesFirst() throws IOException {
        String source = Files.readString(Path.of("src/main/java/com/diridium/rbac/RbacServicePlugin.java"));
        int start = source.indexOf("public void start() {");
        assertTrue(start >= 0, "RbacServicePlugin.start() not found");
        String body = source.substring(start + "public void start() {".length()).strip();
        assertTrue(body.startsWith("ObjectXMLSerializer.getInstance().allowTypes("),
                "RbacServicePlugin.start() has to begin with ObjectXMLSerializer.getInstance().allowTypes(...)");
        assertTrue(body.substring(0, body.indexOf(';')).contains("Role.class.getPackage().getName() + \".**\""),
                "RbacServicePlugin.start() has to whitelist the whole com.diridium.rbac package");
    }
}
