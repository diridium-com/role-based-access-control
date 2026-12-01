// SPDX-FileCopyrightText: Copyright 2026 Diridium Technologies Inc.
// SPDX-License-Identifier: MPL-2.0

package com.diridium.rbac;

import static org.junit.jupiter.api.Assertions.assertEquals;

import javax.swing.JTextField;

import org.junit.jupiter.api.Test;

/** What the Swing role editor saves for its name and description fields. */
class RoleEditorSavedTextTest {

    @Test
    void aTextFieldShowsAStoredLineBreakAsASpace() {
        // The reason the editor compares with what the field showed after loading, not with the stored value.
        JTextField field = new JTextField();
        field.setText("Lab\nX");
        assertEquals("Lab X", field.getText());
    }

    @Test
    void anUneditedFieldSavesTheStoredValue() {
        assertEquals("Lab\nX", RoleEditorDialog.savedText("Lab\nX", "Lab X", "Lab X"));
        assertEquals(" Lab ", RoleEditorDialog.savedText(" Lab ", " Lab ", " Lab "), "even its spaces");
    }

    @Test
    void anEditedFieldSavesWhatItShows_trimmed() {
        assertEquals("Lab Y", RoleEditorDialog.savedText("Lab\nX", "Lab X", " Lab Y "));
        assertEquals("New", RoleEditorDialog.savedText(null, "", " New "), "a new role");
    }
}
