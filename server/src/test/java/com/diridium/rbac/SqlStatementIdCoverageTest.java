// SPDX-FileCopyrightText: Copyright 2025-2026 Diridium Technologies Inc.
// SPDX-License-Identifier: MPL-2.0

package com.diridium.rbac;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

/**
 * Cross-checks every MyBatis statement id the server code names, through
 * {@code RbacRepository.stmt("...")}, against the ids declared in
 * {@code sqlmap.xml}. The repository unit tests mock {@code SqlSession}, so a
 * typo'd statement id passes the suite and only blows up at runtime with
 * "Mapped Statement not found". The ids are read from the sources, so a new
 * one is checked without anyone listing it.
 *
 * <p>{@code sqlmap.xml} lives in the {@code package} module (not on the server
 * test classpath), so it is read from the filesystem relative to the module
 * basedir.</p>
 */
class SqlStatementIdCoverageTest {

    private static final Pattern STMT_CALL = Pattern.compile("\\bstmt\\(\"([A-Za-z0-9_]+)\"\\)");

    @Test
    void everyReferencedStatementIdIsDeclaredInSqlmap() throws IOException {
        Set<String> inUse = referencedStatementIds();
        assertTrue(inUse.size() > 20, "found only " + inUse.size() + " statement ids in the sources; is the source path right?");
        Set<String> declared = declaredStatementIds();
        for (String id : inUse) {
            assertTrue(declared.contains(id),
                    "sqlmap.xml is missing statement id '" + id + "'; declared ids: " + declared);
        }
    }

    /** Every id the server code passes to {@code stmt("...")}. */
    private static Set<String> referencedStatementIds() throws IOException {
        Set<String> ids = new LinkedHashSet<>();
        try (Stream<Path> files = Files.walk(Path.of("src/main/java"))) {
            for (Path file : files.filter(p -> p.toString().endsWith(".java")).toList()) {
                Matcher m = STMT_CALL.matcher(Files.readString(file));
                while (m.find()) {
                    ids.add(m.group(1));
                }
            }
        }
        return ids;
    }

    private static Set<String> declaredStatementIds() throws IOException {
        String xml = Files.readString(locateSqlmap());
        Set<String> ids = new LinkedHashSet<>();
        Matcher m = Pattern.compile("id=\"([a-zA-Z0-9_]+)\"").matcher(xml);
        while (m.find()) {
            ids.add(m.group(1));
        }
        return ids;
    }

    /** Resolves sqlmap.xml whether tests run from the server module dir or the reactor root. */
    private static Path locateSqlmap() {
        Path base = Paths.get(System.getProperty("user.dir"));
        Path fromModule = base.resolve("../package/resources/sqlmap.xml").normalize();
        if (Files.exists(fromModule)) {
            return fromModule;
        }
        Path fromRoot = base.resolve("package/resources/sqlmap.xml").normalize();
        if (Files.exists(fromRoot)) {
            return fromRoot;
        }
        throw new IllegalStateException("Could not locate sqlmap.xml from " + base);
    }
}
