// SPDX-FileCopyrightText: Copyright 2026 Diridium Technologies Inc.
// SPDX-License-Identifier: MPL-2.0

package com.diridium.rbac;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

/**
 * Queries go through the MyBatis statements in {@code sqlmap.xml}. {@link RbacMigrator} is the only class that uses
 * JDBC, because it reads {@code DatabaseMetaData} to see which tables and columns exist.
 */
class RawJdbcTest {

    private static final Pattern JDBC = Pattern.compile("\\bjavax?\\.sql\\.|\\bgetConnection\\(");

    @Test
    void onlyTheMigratorUsesJdbc() throws IOException {
        Set<String> users = new TreeSet<>();
        try (Stream<Path> files = Files.walk(Path.of("src/main/java"))) {
            for (Path file : files.filter(p -> p.toString().endsWith(".java")).toList()) {
                if (JDBC.matcher(Files.readString(file)).find()) {
                    users.add(file.getFileName().toString());
                }
            }
        }
        assertEquals(Set.of("RbacMigrator.java"), users, "server classes that name java.sql or javax.sql, or call getConnection()");
    }
}
