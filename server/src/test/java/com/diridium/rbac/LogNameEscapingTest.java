// SPDX-FileCopyrightText: Copyright 2025-2026 Diridium Technologies Inc.
// SPDX-License-Identifier: MPL-2.0

package com.diridium.rbac;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

/**
 * rbac's log lines quote a role, permission, channel, user or plugin name as '{}'. The engine writes log messages as
 * they are, so each such name has to pass through {@link NameCharacters#forLog}. This test reads the server sources
 * and, for every log line, matches each quoted placeholder to its argument by position: that argument has to be a
 * {@code NameCharacters.forLog(...)} call, or the bootstrap admin role's name, which is a constant.
 */
class LogNameEscapingTest {

    private static final Pattern LOG_CALL = Pattern.compile("\\blog\\.(trace|debug|info|warn|error)\\(");

    @Test
    void everyQuotedPlaceholder_getsItsArgumentThroughForLog() throws IOException {
        List<String> missing = new ArrayList<>();
        int quoted = 0;
        try (Stream<Path> files = Files.walk(Path.of("src/main/java"))) {
            for (Path file : files.filter(p -> p.toString().endsWith(".java")).toList()) {
                String source = Files.readString(file);
                Matcher m = LOG_CALL.matcher(source);
                while (m.find()) {
                    List<String> args = split(arguments(source, m.end()));
                    String format = literalText(args.get(0));
                    int arg = 1;
                    for (int i = format.indexOf("{}"); i >= 0; i = format.indexOf("{}", i + 2), arg++) {
                        boolean isQuoted = i > 0 && format.charAt(i - 1) == '\''
                                && i + 2 < format.length() && format.charAt(i + 2) == '\'';
                        if (!isQuoted) {
                            continue;
                        }
                        quoted++;
                        String value = arg < args.size() ? args.get(arg) : "";
                        if (!value.startsWith("NameCharacters.forLog(") && !value.endsWith("BOOTSTRAP_ADMIN_ROLE_NAME")) {
                            missing.add(file.getFileName() + ": \"" + format + "\" argument " + arg + ": " + value);
                        }
                    }
                }
            }
        }
        assertTrue(quoted > 10, "found only " + quoted + " quoted placeholders in log lines; is the source path right?");
        assertTrue(missing.isEmpty(), "quoted placeholders whose argument doesn't go through NameCharacters.forLog: " + missing);
    }

    /** The call's arguments: the text from its opening parenthesis to the matching one. */
    private static String arguments(String source, int from) {
        int depth = 1;
        for (int i = from; i < source.length(); i++) {
            char c = source.charAt(i);
            if (c == '"' || c == '\'') {
                i = endOfLiteral(source, i);
            } else if (c == '(') {
                depth++;
            } else if (c == ')' && --depth == 0) {
                return source.substring(from, i);
            }
        }
        return source.substring(from);
    }

    /** The arguments split at the commas that aren't inside a literal or brackets. */
    private static List<String> split(String args) {
        List<String> out = new ArrayList<>();
        int depth = 0;
        int start = 0;
        for (int i = 0; i < args.length(); i++) {
            char c = args.charAt(i);
            if (c == '"' || c == '\'') {
                i = endOfLiteral(args, i);
            } else if (c == '(' || c == '{' || c == '[') {
                depth++;
            } else if (c == ')' || c == '}' || c == ']') {
                depth--;
            } else if (c == ',' && depth == 0) {
                out.add(args.substring(start, i).strip());
                start = i + 1;
            }
        }
        out.add(args.substring(start).strip());
        return out;
    }

    /** The text of the string literals in the format argument, joined in order. */
    private static String literalText(String format) {
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < format.length(); i++) {
            char c = format.charAt(i);
            if (c == '"') {
                int end = endOfLiteral(format, i);
                text.append(format, i + 1, end);
                i = end;
            } else if (c == '\'') {
                i = endOfLiteral(format, i);
            }
        }
        return text.toString();
    }

    /** The index of the quote that closes the string or char literal opening at {@code open}. */
    private static int endOfLiteral(String text, int open) {
        char quote = text.charAt(open);
        for (int i = open + 1; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\\') {
                i++;
            } else if (c == quote) {
                return i;
            }
        }
        return text.length() - 1;
    }
}
