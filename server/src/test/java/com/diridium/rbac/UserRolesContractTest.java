// SPDX-FileCopyrightText: Copyright 2026 Diridium Technologies Inc.
// SPDX-License-Identifier: MPL-2.0

package com.diridium.rbac;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

/**
 * Pins {@link UserRoles}, the supported way for another plugin to set a user's role. Plugins call it by reflection
 * with no compile-time dependency on rbac, so a rename or a changed signature would not break this build; it would
 * only switch off role assignment in those plugins. The lookups here are the callers' own: the class by name string,
 * the methods through {@link Class#getMethod}, invoked on no instance.
 *
 * <p>The exact set of public methods is pinned too, so adding one fails this test until it is meant: every public
 * method is something plugins can come to rely on. To add one, add it here and in the README's section for plugin
 * authors.</p>
 */
class UserRolesContractTest {

    private static final String CLASS_NAME = "com.diridium.rbac.UserRoles";

    /** name(parameter types) to return type: every public method, all static. */
    private static final Map<String, Class<?>> METHODS = new TreeMap<>(Map.of(
            "isReady()", boolean.class,
            "roleNames()", List.class,
            "adminRoleName()", String.class,
            "currentRoleName(int)", String.class,
            "assign(int,java.lang.String,java.lang.String)", String.class));

    private static final List<String> CODES = List.of("ASSIGNED", "ALREADY_ASSIGNED", "NO_SUCH_ROLE", "LAST_ADMIN",
            "NOT_READY");

    private static Class<?> load() {
        return assertDoesNotThrow(() -> Class.forName(CLASS_NAME, false, UserRolesContractTest.class.getClassLoader()),
                CLASS_NAME + " must keep this exact name: plugins look it up by string");
    }

    @Test
    void theClassKeepsItsName_isPublicFinal_andHasNoPublicConstructor() {
        Class<?> type = load();
        assertEquals(CLASS_NAME, UserRoles.class.getName());
        assertTrue(Modifier.isPublic(type.getModifiers()) && Modifier.isFinal(type.getModifiers()));
        for (Constructor<?> constructor : type.getDeclaredConstructors()) {
            assertFalse(Modifier.isPublic(constructor.getModifiers()), "no public constructor: callers use the static methods");
        }
    }

    @Test
    void itsPublicMethods_areExactlyThese_allStatic() {
        Map<String, Class<?>> found = new TreeMap<>();
        for (Method m : load().getDeclaredMethods()) {
            if (!Modifier.isPublic(m.getModifiers())) {
                continue;
            }
            assertTrue(Modifier.isStatic(m.getModifiers()), m.getName() + " must be static");
            String params = Arrays.stream(m.getParameterTypes()).map(Class::getName).collect(Collectors.joining(","));
            found.put(m.getName() + "(" + params + ")", m.getReturnType());
        }
        assertEquals(METHODS, found);
    }

    @Test
    void theCodes_arePublicStringConstants_eachTheValueOfItsName() throws Exception {
        TreeSet<String> found = new TreeSet<>();
        for (Field f : load().getDeclaredFields()) {
            int modifiers = f.getModifiers();
            if (Modifier.isPublic(modifiers)) {
                assertTrue(Modifier.isStatic(modifiers) && Modifier.isFinal(modifiers), f.getName());
                assertEquals(String.class, f.getType(), f.getName());
                assertEquals(f.getName(), f.get(null), f.getName());
                found.add(f.getName());
            }
        }
        assertEquals(new TreeSet<>(CODES), found);
    }

    @Test
    void beforeRbacStarts_isReadyIsFalse_assignIsNotReady_andTheReadsThrow() throws Exception {
        RbacRepository.close();
        Class<?> type = load();
        assertEquals(false, type.getMethod("isReady").invoke(null));
        assertEquals("NOT_READY", type.getMethod("assign", int.class, String.class, String.class)
                .invoke(null, 12, "Billing", "a plugin"));
        for (Method read : List.of(type.getMethod("roleNames"), type.getMethod("adminRoleName"))) {
            InvocationTargetException thrown = assertThrows(InvocationTargetException.class, () -> read.invoke(null));
            assertEquals(IllegalStateException.class, thrown.getCause().getClass(), read.getName());
        }
        InvocationTargetException thrown = assertThrows(InvocationTargetException.class,
                () -> type.getMethod("currentRoleName", int.class).invoke(null, 12));
        assertEquals(IllegalStateException.class, thrown.getCause().getClass());
    }
}
