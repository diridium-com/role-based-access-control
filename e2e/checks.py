# SPDX-FileCopyrightText: Copyright 2026 Diridium Technologies Inc.
# SPDX-License-Identifier: MPL-2.0

"""The fresh scenario's checks, one function per feature. Each takes the Report and a World: the engine, the
admin's session, the test users' sessions and ids, the roles and the channels the scenario made."""

import json
import re
import time
import types
import uuid
import xml.etree.ElementTree as ET
import urllib.parse

import rbac as b
from oie import Api

# rbac refuses with HTTP 403 and puts the reason in the status line (measured on OIE 4.7.0).
NO_ROLE = "Missing permission: any (no role assigned)"


def missing(permission):
    return f"Missing permission: {permission}"


def expect(r, label, api, method, path, statuses, reason=None, body=None, query=None, content_type="application/xml"):
    """One call as one user. statuses: the HTTP statuses that pass. reason: the exact reason phrase wanted,
    checked only when given. Returns (status, text)."""
    status, text = api.request(method, path, body, content_type=content_type, query=query)
    ok = status in statuses and (reason is None or api.reason == reason)
    r.check(label, ok, f"HTTP {status} {api.reason!r}: {text[:150]}")
    return status, text


def world(engine, api, password):
    return types.SimpleNamespace(engine=engine, api=api, password=password, users={}, ids={}, roles={},
                                 channels={})


def add_user(w, key, role_key=None, uid=None):
    """Engine user rbac-e2e-<key>, created unless uid says it exists, assigned the role w.roles[role_key] when
    given, and logged in. Its session and id go in w.users[key] and w.ids[key]."""
    name = "rbac-e2e-" + key
    if uid is None:
        uid = b.create_user(w.api, name, w.password)
    if role_key:
        status, text = b.assign_role(w.api, uid, w.roles[role_key])
        if status not in (200, 204):
            raise RuntimeError(f"assign {role_key} to {name}: HTTP {status} {w.api.reason}: {text[:200]}")
    session = Api(w.engine.port, name, w.password)
    session.login(wait=60)
    w.users[key], w.ids[key] = session, uid
    return session


# The latest schema version rbac's migrator writes. scenarios.py uses it too.
LATEST_SCHEMA = 4

# ---------- first install: seeding

def seeding(r, w, db, dbname, early_users):
    """The tables, the schema version, and the admin role with every user that existed before the install."""
    log = w.engine.log()
    # v3 converts SQL Server's text columns of an older install; a fresh install's tables are created converted.
    for step in [f"Applying RBAC schema v{n}" for n in range(1, LATEST_SCHEMA + 1) if n != 3]:
        r.check(f"mirth.log: {step}", step in log)
    tables = db.plugin_table_count(dbname)
    if tables is None:
        r.note("tables", "not read for Derby (embedded in the engine); the REST checks still run")
    else:
        r.check("rbac's four tables exist", tables == 4, f"found {tables}")
        version = db.schema_version(dbname)
        r.check(f"schema_version is {LATEST_SCHEMA} in CONFIGURATION", version == LATEST_SCHEMA, f"found {version}")
    admin_role = b.admin_role(w.api)
    r.check("exactly one role carries the admin flag", admin_role is not None, str(b.roles(w.api)))
    if admin_role is None:
        return None
    r.check("the admin role is the seeded Administrator", admin_role["name"] == "Administrator", admin_role["name"])
    for name, uid in [("admin", "1")] + early_users:
        got = b.user_role(w.api, uid)
        r.check(f"{name}, a user before the install, holds the admin role", got and got["id"] == admin_role["id"],
                str(got))
    return admin_role


# ---------- roles over REST, on this database

def role_crud(r, w):
    """Create, read, update and delete. The name has characters outside Latin-1, for the database's character
    set; creating a role on Oracle is what failed in 1.1.2 (issue #10), and SQL Server lost the characters until
    schema v3 (issue #34)."""
    a, chans = w.api, w.channels

    name = "e2e Rôle ünïcödé 角色"
    perms = {"viewChannels", "viewDashboard", "viewMessages", "viewAlerts", "View Roles"}
    rid = b.create_role(a, name, sorted(perms), [chans["A"], chans["B"]])
    got = b.roles(a).get(rid) or {}
    r.check("a created role reads back with its permissions and channels",
            got.get("permissions") == perms and got.get("channelIds") == {chans["A"], chans["B"]}, str(got))
    r.check("a created role reads back with its name, characters outside Latin-1 included",
            got.get("name") == name, repr(got.get("name")))
    status, _ = b.post_role(a, b.role_xml(name, ["viewChannels"]))
    r.check("a second role with the same name is refused (409)", status == 409, f"HTTP {status} {a.reason}")
    new_perms = {"viewChannels", "manageChannels"}
    status, text = b.put_role(a, rid, b.role_xml(name + " 2", sorted(new_perms), [chans["A"]], description="changed"))
    got = b.roles(a).get(rid) or {}
    r.check("an update changes the description, permissions and channels",
            status in (200, 204) and got.get("description") == "changed" and got.get("permissions") == new_perms
            and got.get("channelIds") == {chans["A"]}, f"HTTP {status}: {got}")
    r.check("an update changes the name", got.get("name") == name + " 2", repr(got.get("name")))
    status, _ = b.delete_role(a, rid)
    r.check("a role can be deleted", status in (200, 204) and rid not in b.roles(a), f"HTTP {status}")

    status, _ = a.request("GET", f"{b.RBAC}/roles/{rid}")
    r.check("a deleted role is gone (404)", status == 404, f"HTTP {status}")

    # The restricted flag: a role restricted to no channel is a state of its own, and a caller that sends channels
    # without the flag (a release before schema v4) still gets a restricted role.
    none = b.create_role(a, "e2e no channels", ["viewChannels"], restricted=True)
    got = b.roles(a).get(none) or {}
    r.check("a role restricted to no channel reads back restricted, with no channels",
            got.get("restricted") is True and got.get("channelIds") == set(), str(got))
    status, _ = b.put_role(a, none, b.role_xml("e2e no channels", ["viewChannels"], restricted=False))
    got = b.roles(a).get(none) or {}
    r.check("switching the role to every channel reads back unrestricted",
            status in (200, 204) and got.get("restricted") is False, f"HTTP {status}: {got}")
    legacy = b.role_xml("e2e no channels", ["viewChannels"], [chans["A"]])  # no flag, as before schema v4
    status, _ = b.put_role(a, none, legacy)
    got = b.roles(a).get(none) or {}
    r.check("a role sent with channels and no flag is stored restricted",
            status in (200, 204) and got.get("restricted") is True and got.get("channelIds") == {chans["A"]},
            f"HTTP {status}: {got}")
    b.delete_role(a, none)


def unicode_role_name(r, api, where=""):
    """A role name with characters outside Latin-1 reads back intact, and a second role with it is refused. On
    SQL Server this needs the NVARCHAR columns of schema step v3."""
    name = "e2e Rôle ünïcödé 角色 v3"
    rid = b.create_role(api, name, ["viewChannels"])
    got = (b.roles(api).get(rid) or {}).get("name")
    r.check(f"{where}a role name with characters outside Latin-1 reads back intact", got == name, repr(got))
    status, _ = b.post_role(api, b.role_xml(name, ["viewChannels"]))
    r.check(f"{where}a second role with that name is refused (409)", status == 409, f"HTTP {status} {api.reason}")
    b.delete_role(api, rid)


# ---------- the admin floor

def admin_floor(r, w, admin_role):
    """Three users hold the admin role after the install: admin, early-1 and early-2. Two can leave it; the
    last one can't, and can't be deleted, even by an admin."""
    a, admin_id = w.api, admin_role["id"]
    early1, early2 = w.ids["early-1"], w.ids["early-2"]
    status, _ = b.assign_role(a, early2, w.roles["viewer"])
    r.check("an admin user can be moved to another role while other admins remain", status in (200, 204),
            f"HTTP {status} {a.reason}")
    status, _ = b.remove_role(a, early1)
    r.check("an admin user's role can be removed while another admin remains", status in (200, 204),
            f"HTTP {status} {a.reason}")
    status, text = b.remove_role(a, "1")
    r.check("the last admin's role can't be removed (400)",
            status == 400 and "last admin" in text, f"HTTP {status}: {text[:150]}")
    status, text = b.assign_role(a, "1", w.roles["viewer"])
    r.check("the last admin can't be moved to another role (400)",
            status == 400 and "last admin" in text, f"HTTP {status}: {text[:150]}")
    expect(r, "the last admin user can't be deleted, even by an admin (403)", a, "DELETE", "/users/1", (403,),
           "Cannot delete the last administrator; assign another user to the Administrator role first")
    r.check("admin still holds the admin role", (b.user_role(a, "1") or {}).get("id") == admin_id)
    status, _ = b.assign_role(a, early1, admin_id)
    r.check("a user can be given the admin role", status in (200, 204), f"HTTP {status} {a.reason}")

    status, text = b.delete_role(a, admin_id)
    r.check("the admin role can't be deleted (400)", status == 400 and "admin role" in text,
            f"HTTP {status}: {text[:150]}")
    role = b.roles(a)[admin_id]
    fewer = sorted(role["permissions"] - {"viewChannels"})
    status, text = b.put_role(a, admin_id, b.role_xml(role["name"], fewer, is_admin=True))
    r.check("the admin role can't lose a permission (400)", status == 400 and "retain" in text,
            f"HTTP {status}: {text[:150]}")
    status, text = b.put_role(a, admin_id, b.role_xml(role["name"], sorted(role["permissions"]), [w.channels["A"]],
                                                      is_admin=True))
    r.check("the admin role can't be limited to channels (400)", status == 400 and "channel" in text,
            f"HTTP {status}: {text[:150]}")


# ---------- what each role can and can't do

def matrix(r, w):
    u, c = w.users, w.channels
    norole, viewer, chans = u["no-role"], u["viewer"], u["channel-a"]

    # No role: refused, except the calls rbac allows every signed-in user.
    expect(r, "no role: /users/current is refused", norole, "GET", "/users/current", (403,), NO_ROLE)
    expect(r, "no role: server settings are refused", norole, "GET", "/server/settings", (403,), NO_ROLE)
    expect(r, "no role: /server/status is allowed", norole, "GET", "/server/status", (200,))
    status, perms = b.my_permissions(norole)
    r.check("no role: my-permissions is allowed and empty", status == 200 and perms == set(), f"HTTP {status}: {perms}")
    status, ids = b.channel_ids(norole)
    r.check("no role: /channels answers with an empty list (the engine's own fallback)", status == 200 and ids == set(),
            f"HTTP {status}: {ids}")

    # Read-only: reads work, changes and other areas are refused with the permission named.
    status, ids = b.channel_ids(viewer)
    r.check("read-only: /channels lists every channel", status == 200 and set(c.values()) <= ids, f"HTTP {status}")
    expect(r, "read-only: server settings are refused", viewer, "GET", "/server/settings", (403,),
           missing("viewServerSettings"))
    expect(r, "read-only: creating a user is refused", viewer, "POST", "/users",
           (403,), missing("manageUsers"), body="<user><username>rbac-e2e-x</username></user>")
    expect(r, "read-only: removing a channel is refused", viewer, "DELETE", f"/channels/{c['B']}", (403,),
           missing("manageChannels"))
    expect(r, "read-only: rbac's role list is refused", viewer, "GET", b.RBAC + "/roles", (403,), missing("View Roles"))
    status, perms = b.my_permissions(viewer)
    r.check("read-only: my-permissions lists its role's grants", perms == {"viewChannels", "viewDashboard"},
            f"HTTP {status}: {perms}")

    # Users: without manageUsers, /users shows only yourself, and only your own password can change.
    status, names = b.visible_users(viewer)
    r.check("read-only: /users shows only its own record", status == 200 and names == ["rbac-e2e-viewer"],
            f"HTTP {status}: {names}")
    expect(r, "read-only: changing its own password is allowed", viewer, "PUT", f"/users/{w.ids['viewer']}/password",
           (200, 204), body=w.password, content_type="text/plain")
    expect(r, "read-only: changing another user's password is refused", viewer, "PUT",
           f"/users/{w.ids['no-role']}/password", (403,), missing("manageUsers"), body=w.password,
           content_type="text/plain")

    # Channel restrictions, as the engine applies them: lists filtered, single-channel reads refused,
    # bulk changes silently limited to the allowed channels.
    allowed = {c["A"], c["A2"]}
    status, ids = b.channel_ids(chans)
    r.check("channel-limited: /channels lists only its channels", status == 200 and ids == allowed, f"HTTP {status}: {ids}")
    status, ids = b.ids_and_names(chans)
    r.check("channel-limited: idsAndNames lists only its channels", status == 200 and ids == allowed,
            f"HTTP {status}: {ids}")
    expect(r, "channel-limited: its own channel's statistics are readable", chans, "GET",
           f"/channels/{c['A']}/statistics", (200, 204))
    expect(r, "channel-limited: another channel's statistics are refused", chans, "GET",
           f"/channels/{c['B']}/statistics", (403,))
    status, _ = chans.request("DELETE", "/channels", query={"channelId": [c["A2"], c["B2"]]})
    _, ids = b.channel_ids(w.api)
    r.check("channel-limited: a bulk remove of an allowed and a disallowed channel removes only the allowed one",
            status in (200, 204) and ids is not None and c["A2"] not in ids and c["B2"] in ids,
            f"HTTP {status}; admin sees {ids}")

    # rbac's own servlet: View Roles reads, Manage Roles changes; neither makes an admin.
    rv, rm = u["role-viewer"], u["role-manager"]
    expect(r, "View Roles: the role list is allowed", rv, "GET", b.RBAC + "/roles", (200,))
    expect(r, "View Roles: creating a role is refused", rv, "POST", b.RBAC + "/roles", (403,), missing("Manage Roles"),
           body=b.role_xml("e2e by role-viewer", ["viewChannels"]))
    expect(r, "View Roles: assigning a role is refused", rv, "POST",
           f"{b.RBAC}/users/{w.ids['no-role']}/role/{w.roles['viewer']}", (403,), missing("Manage Roles"))
    status, text = b.post_role(rm, b.role_xml("e2e made admin by role-manager", ["viewChannels"], is_admin=True))
    made = [x for x in b.roles(w.api).values() if x["name"] == "e2e made admin by role-manager"]
    r.check("Manage Roles: a role created with the admin flag is stored without it",
            status in (200, 201) and len(made) == 1 and not made[0]["isAdmin"], f"HTTP {status}: {made}")
    status, text = b.delete_role(rm, b.admin_role(w.api)["id"])
    r.check("Manage Roles: the admin role can't be deleted (400)", status == 400, f"HTTP {status}: {text[:150]}")

    # A second user in the admin role gets everything, like admin.
    early1 = u["early-1"]
    for path in ("/server/settings", b.RBAC + "/roles", b.DATA_PRUNER + "/status"):
        expect(r, f"second admin user: GET {path} is allowed", early1, "GET", path, (200,))


def data_pruner(r, w):
    """An extension bundled with the engine, gated by its own grants: rbac enforces extension operations
    for an extension other than itself."""
    u, dp = w.users, b.DATA_PRUNER
    expect(r, "no Data Pruner grants: its status is refused", u["viewer"], "GET", dp + "/status", (403,),
           missing("View Settings"))
    expect(r, "View Settings: Data Pruner's status is allowed", u["pruner-view"], "GET", dp + "/status", (200,))
    expect(r, "View Settings: starting Data Pruner is refused", u["pruner-view"], "POST", dp + "/_start", (403,),
           missing("Start / Stop"))
    expect(r, "View Settings + Start / Stop: starting Data Pruner is allowed", u["pruner-all"], "POST", dp + "/_start",
           (200, 204))
    expect(r, "View Settings + Start / Stop: stopping Data Pruner is allowed", u["pruner-all"], "POST", dp + "/_stop",
           (200, 204))


def plugin_settings(r, w):
    """The engine's plugin-settings calls, GET and PUT /extensions/{name}/properties. rbac's own settings are for
    the admin role only, and a name that isn't exactly an installed extension's is refused: MySQL and SQL Server
    match settings by name ignoring case, so before this a read-only user read and wiped Data Pruner's settings
    as "data pruner" (measured on MySQL)."""
    a, viewer = w.api, w.users["viewer"]

    def path(name):
        return "/extensions/" + urllib.parse.quote(name) + "/properties"

    setting = '<properties><property name="rbac-e2e">x</property></properties>'
    expect(r, "admin: rbac's settings are readable", a, "GET", path(b.PLUGIN_NAME), (200,))
    expect(r, "read-only: reading rbac's settings is refused", viewer, "GET", path(b.PLUGIN_NAME), (403,),
           "Reading rbac's settings needs the admin role.")
    expect(r, "read-only: changing rbac's settings is refused", viewer, "PUT", path(b.PLUGIN_NAME), (403,),
           "Changing rbac's settings needs the admin role.", body=setting, query={"mergeProperties": "true"})
    status, before = a.request("GET", path("Data Pruner"))
    r.check("admin: Data Pruner's settings are readable", status == 200, f"HTTP {status}")
    for name in ("role-based access control", "data pruner", "Data Pruner "):
        reason = f"There's no installed extension named '{name}'."
        expect(r, f"read-only: reading the settings of '{name}' is refused", viewer, "GET", path(name), (403,), reason)
        expect(r, f"read-only: replacing the settings of '{name}' is refused", viewer, "PUT", path(name), (403,),
               reason, body=setting, query={"mergeProperties": "false"})
    r.check("Data Pruner's settings are unchanged", a.request("GET", path("Data Pruner"))[1] == before)
    expect(r, "read-only: Data Pruner's settings by their exact name still need View Settings", viewer, "GET",
           path("Data Pruner"), (403,), missing("View Settings"))
    expect(r, "View Settings: Data Pruner's settings by their exact name are readable", w.users["pruner-view"], "GET",
           path("Data Pruner"), (200,))


def cache(r, w):
    """A change to a role applies to its users' next request, with no restart."""
    viewer, rid = w.users["viewer"], w.roles["viewer"]
    role = b.roles(w.api)[rid]
    expect(r, "cache: before the change, server settings are refused", viewer, "GET", "/server/settings", (403,))
    b.put_role(w.api, rid, b.role_xml(role["name"], sorted(role["permissions"] | {"viewServerSettings"})))
    expect(r, "cache: right after viewServerSettings is granted, server settings are allowed", viewer, "GET",
           "/server/settings", (200,))
    b.put_role(w.api, rid, b.role_xml(role["name"], sorted(role["permissions"])))
    expect(r, "cache: right after it is taken away again, server settings are refused", viewer, "GET",
           "/server/settings", (403,), missing("viewServerSettings"))


# The labelled operations labelled_operations calls as roles that aren't admins. On an engine that doesn't label
# them (OIE 4.7.0), rbac logs each of these calls as an unknown operation.
DOCUMENT_WRITER_TEST = "Document Connector Service#testWrite"
LABEL_PROBE_OPERATIONS = (DOCUMENT_WRITER_TEST, "JMS Connector Service#getTemplates", "getProperty")


def labelled_operations(r, w):
    """Operations whose permission the engine labels: a connector's calls, which arrive through the servlet
    interface the connector registers, and engine calls in its core API. OIE 4.7.0 labels none of these, so rbac
    allows them with an "allowing unknown operation" warning; on an engine that labels them, rbac refuses a role
    without the label's permission. Each refusal check passes in either case and fails on anything else. The
    connector call and getProperty must be both one or both the other: a mix means rbac read the core labels but
    not the connector ones (or the reverse). A note says which the engine is. Calls a role is allowed in both cases
    are plain checks. A user's preferences are checked in user_preferences: rbac decides those itself. First, the
    labels rbac read at startup: more than none, how many in a note, and no extension whose labels failed to read."""
    log = w.engine.log()
    counts = [int(n) for n in re.findall(r"Read (\d+) permission labels from the extensions' registered servlet", log)]
    r.check("rbac read the extensions' permission labels at startup", bool(counts) and counts[-1] > 0,
            f"counts logged: {counts}")
    if counts:
        r.note("permission labels read at startup", str(counts[-1]))
    r.check("no extension's labels failed to read", "could not read the permission labels" not in log.lower(),
            "see mirth.log")
    viewer, editor, every, norole = (w.users[k] for k in ("viewer", "channel-a", "every-permission", "no-role"))
    test_write = ("POST", "/connectors/doc/_testWrite", w.engine.home)
    test_query = {"channelId": w.channels["A"], "channelName": "rbac e2e A"}
    seen = set()

    def refused_or_unknown(label, api, runtime_name, permission, method, path, body=None, query=None,
                           content_type="application/xml", accept="application/xml", modes=seen):
        start = len(w.engine.log())
        status, text = api.request(method, path, body, content_type=content_type, accept=accept, query=query)
        logged = f"allowing unknown operation '{runtime_name}'" in w.engine.log()[start:]
        if status == 403 and api.reason == missing(permission):
            modes.add("labelled")
            r.check(label, True)
        elif status < 400 and logged:
            modes.add("unlabelled")
            r.check(label, True)
        else:
            r.check(label, False, f"HTTP {status} {api.reason!r}, unknown-operation line: {logged}: {text[:150]}")

    method, path, directory = test_write
    refused_or_unknown("labels: read-only is refused the Document Writer test, or the engine doesn't label it",
                       viewer, DOCUMENT_WRITER_TEST, "manageChannels", method, path, directory,
                       query=test_query, content_type="text/plain")
    expect(r, "labels: manageChannels runs the Document Writer test", editor, method, path, (200,), body=directory,
           query=test_query, content_type="text/plain")
    expect(r, "labels: read-only reads the JMS templates (viewChannels)", viewer, "GET", "/connectors/jms/templates",
           (200,))
    expect(r, "labels: no role is refused the JMS templates", norole, "GET", "/connectors/jms/templates", (403,),
           NO_ROLE)

    property_query = {"group": "core", "name": "smtp.host"}
    refused_or_unknown("labels: read-only is refused getProperty, or the engine doesn't label it", viewer,
                       "getProperty", "viewServerSettings", "GET", "/server/property", query=property_query,
                       accept="text/plain")
    status, _ = every.request("GET", "/server/property", query=property_query, accept="text/plain")
    r.check("labels: viewServerSettings reads getProperty", status in (200, 204), f"HTTP {status} {every.reason!r}")

    def described(modes, what):
        if modes == {"labelled"}:
            return f"the engine labels {what} and rbac enforces the labels"
        if modes == {"unlabelled"}:
            return f"the engine doesn't label {what} (rbac allows them as unknown)"
        return f"{what}: mixed, {sorted(modes)}"

    r.check("labels: the engine labels the connector call and getProperty both or neither", len(seen) == 1,
            str(sorted(seen)))
    r.note("labels", described(seen, "the connector call and getProperty"))


def unsafe_names(r, w):
    """A new role name or a new permission with a control character, a line break or a bidirectional control character
    is refused, and so is a new description with a control character other than a tab or a line break. In a log line
    such a name could forge a line of its own or read reversed, and a character XML can't carry stops both
    Administrators from listing roles."""
    message = "A role name or permission can't contain control characters or line breaks."
    for label, name, perms in (("a line break in a new role's name", "rbac e2e\nunsafe", ["viewChannels"]),
                               ("a control character in a new permission", "rbac e2e unsafe permission",
                                ["viewChannels", "rbac e2e\u0085unsafe"]),
                               ("a right-to-left override in a new role's name", "rbac e2e \u202eunsafe",
                                ["viewChannels"])):
        status, text = w.api.request("POST", b.RBAC + "/roles", b.role_xml(name, perms))
        r.check(f"unsafe names: {label} is refused", status == 400 and message in text + w.api.reason,
                f"HTTP {status} {w.api.reason!r}: {text[:150]}")
    described = "A role description can't contain control characters other than tabs and line breaks."
    status, text = w.api.request("POST", b.RBAC + "/roles", b.role_xml("rbac e2e unsafe description", ["viewChannels"],
                                                                       description="rbac e2e\x07bell"))
    r.check("unsafe names: a bell character in a new description is refused",
            status == 400 and described in text + w.api.reason, f"HTTP {status} {w.api.reason!r}: {text[:150]}")


def unregistered_grant(r, w):
    """A role holding a permission no plugin registers, as after a plugin renames its permission or is removed. rbac
    logs the role and the permission once, the first time one of the role's users is refused for a missing permission,
    and not again."""
    name, perm = "rbac e2e unregistered", "rbac e2e unregistered permission"
    w.roles["unregistered"] = b.create_role(w.api, name, ["viewDashboard", "viewChannels", perm])
    user = add_user(w, "unregistered", "unregistered")
    start = len(w.engine.log())
    for i in (1, 2):
        expect(r, f"unregistered grant: refusal {i} for the role holding it", user, "GET", "/server/settings", (403,),
               missing("viewServerSettings"))
    line = (f"RBAC: role '{name}' holds the permission '{perm}', which no installed plugin registers. "
            "If a plugin renamed it, grant the role the new name.")
    count = w.engine.log()[start:].count(line)
    r.check("unregistered grant: rbac logs the role and the permission once", count == 1, f"{count} lines")
    # Remove the role again: an import drops permissions the engine doesn't offer, so the same-engine export and
    # import later in the scenario would plan this role as an OVERWRITE instead of UNCHANGED.
    unassigned, _ = b.remove_role(w.api, w.ids["unregistered"])
    deleted, _ = b.delete_role(w.api, w.roles.pop("unregistered"))
    r.check("unregistered grant: its role is removed again", unassigned in (200, 204) and deleted in (200, 204),
            f"unassign HTTP {unassigned}, delete HTTP {deleted}")


def orphaned_permissions(r, w):
    """The admin-only Orphaned Permissions list and removal. A role holding a permission no plugin registers is
    listed, nothing the engine or a plugin registers is, a removal takes only what is still orphaned, and a View Roles
    and Manage Roles holder who is not the admin role is refused both calls."""
    name, perm = "rbac e2e orphaned", "rbac e2e orphaned permission"
    rid = b.create_role(w.api, name, ["viewDashboard", "viewChannels", perm])
    status, text = w.api.request("GET", b.RBAC + "/roles/_unregistered")
    rows = set()
    if status == 200:
        rows = {(g.findtext("roleId"), g.findtext("permission"))
                for g in ET.fromstring(text).iter("com.diridium.rbac.UnregisteredGrant")}
    r.check("orphaned permissions: the admin's list has the made-up grant", (str(rid), perm) in rows,
            f"HTTP {status}: {sorted(rows)[:5]}")
    registered = {p for _, p in rows} & b.available_permissions(w.api)
    r.check("orphaned permissions: nothing the engine or a plugin registers is listed", not registered,
            f"listed: {sorted(registered)}")

    removal = ("<com.diridium.rbac.UnregisteredGrants><grants>"
               + "".join(f"<com.diridium.rbac.UnregisteredGrant><roleId>{rid}</roleId><permission>{p}</permission>"
                         "</com.diridium.rbac.UnregisteredGrant>" for p in (perm, "viewDashboard"))
               + "</grants></com.diridium.rbac.UnregisteredGrants>")
    w.roles["orphan_manager"] = b.create_role(w.api, "rbac e2e roles manager",
                                              ["viewDashboard", "viewChannels", "View Roles", "Manage Roles"])
    manager = add_user(w, "orphanmanager", "orphan_manager")
    expect(r, "orphaned permissions: a View Roles and Manage Roles holder is refused the list", manager, "GET",
           b.RBAC + "/roles/_unregistered", (403,), "Listing orphaned permissions needs the admin role.")
    expect(r, "orphaned permissions: and the removal", manager, "POST", b.RBAC + "/roles/_unregistered/_remove",
           (403,), "Removing orphaned permissions needs the admin role.", body=removal)

    status, text = w.api.request("POST", b.RBAC + "/roles/_unregistered/_remove", removal)
    removed = ET.fromstring(text).text if status == 200 and text.strip() else None
    held = b.roles(w.api)[rid]["permissions"]
    r.check("orphaned permissions: the removal takes the made-up grant and leaves the engine's",
            status == 200 and removed == "1" and held == {"viewDashboard", "viewChannels"},
            f"HTTP {status} removed={removed!r} role now holds {sorted(held)}")

    unassigned, _ = b.remove_role(w.api, w.ids["orphanmanager"])
    deleted = [b.delete_role(w.api, x)[0] for x in (rid, w.roles.pop("orphan_manager"))]
    r.check("orphaned permissions: its roles are removed again", unassigned in (200, 204)
            and all(d in (200, 204) for d in deleted), f"unassign HTTP {unassigned}, delete HTTP {deleted}")


# The deploy script user_roles runs: it calls UserRoles the way another plugin does, by reflection, and logs what
# each call returned on one line. @ROLE@, @ROLE_UPPER@, @UID@, @NO_USER@ and @MARK@ are filled in by user_roles.
# Rhino unwraps the InvocationTargetException Method.invoke throws (measured on OIE 4.7.0), so the script sees the
# exception assign threw; a Java caller gets it as that InvocationTargetException's cause.
USER_ROLES_SCRIPT = r"""var out = [];
function put(key, value) {
    out.push(key + '=' + value);
}
function n(x) {
    return java.lang.Integer.valueOf(String(x));
}
try {
    var type = java.lang.Class.forName('com.diridium.rbac.UserRoles');
    var INT = java.lang.Integer.TYPE;
    var STR = java.lang.String;
    var assign = type.getMethod('assign', INT, STR, STR);
    var current = type.getMethod('currentRoleName', INT);
    var plugin = 'rbac e2e caller';
    put('ready', type.getMethod('isReady').invoke(null));
    put('names_has_role', type.getMethod('roleNames').invoke(null).contains(@ROLE@));
    put('admin', type.getMethod('adminRoleName').invoke(null));
    put('current_before', current.invoke(null, n(@UID@)));
    put('assign', assign.invoke(null, n(@UID@), @ROLE@, plugin));
    put('assign_again', assign.invoke(null, n(@UID@), @ROLE@, plugin));
    put('assign_missing', assign.invoke(null, n(@UID@), 'rbac e2e no such role', plugin));
    put('assign_case', assign.invoke(null, n(@UID@), @ROLE_UPPER@, plugin));
    put('current_after', current.invoke(null, n(@UID@)));
    try {
        assign.invoke(null, n(@NO_USER@), @ROLE@, plugin);
        put('assign_unknown', 'no exception');
    } catch (x) {
        var thrown = x.javaException;
        if (thrown instanceof java.lang.reflect.InvocationTargetException) {
            thrown = thrown.getCause();
        }
        put('assign_unknown', thrown ? thrown.getClass().getName() : String(x));
    }
    put('last_admin', assign.invoke(null, n(1), @ROLE@, plugin));
    put('admin_after', current.invoke(null, n(1)));
} catch (e) {
    put('error', e);
}
logger.info(@MARK@ + ' ' + out.join(' || '));
return;"""


def user_roles(r, w):
    """UserRoles, the supported way for another plugin to set a user's role, called from a channel deploy script the
    way a plugin calls it: by reflection, on the engine, with no signed-in user. Each code assign returns, the role's
    name compared exactly, the last admin kept on the admin role, one audit event naming the calling plugin, and the
    user's cached permissions refreshed at once."""
    a = w.api
    role_name = "rbac e2e plugin role"
    rid = b.create_role(a, role_name, ["viewDashboard", "viewChannels", "viewServerSettings"])
    session = add_user(w, "pluginuser")
    uid = w.ids["pluginuser"]
    no_user = "987654321"
    expect(r, "UserRoles: before, the user with no role is refused server settings", session, "GET",
           "/server/settings", (403,))
    expect(r, "REST: assigning a role to a user id the engine doesn't have is refused (404)", a, "POST",
           f"{b.RBAC}/users/{no_user}/role/{rid}", (404,))
    r.check("REST: and no assignment is stored for it", b.user_role(a, no_user) is None,
            f"{b.user_role(a, no_user)}")
    admin_role = b.user_role(a, "1")
    # Leave admin as the last user holding the admin role, so the script's assign(1, ...) meets the last-admin rule;
    # the others are put back afterwards.
    others = [other for other in sorted(set(w.ids.values()) - {"1"})
              if (b.user_role(a, other) or {}).get("id") == admin_role["id"]]
    moved = [b.assign_role(a, other, w.roles["viewer"])[0] for other in others]
    r.check("UserRoles: every other admin moved off for the last-admin case", all(s in (200, 204) for s in moved),
            f"other admins {others}, HTTP {moved}")
    if not all(s in (200, 204) for s in moved):
        # With another admin left, the script's assign(1, ...) would move admin itself off the admin role, and every
        # later check in this scenario would fail for that reason. Put back what moved and stop here.
        for other, status in zip(others, moved):
            if status in (200, 204):
                b.assign_role(a, other, admin_role["id"])
        b.delete_role(a, rid)
        return

    cid, mark = str(uuid.uuid4()), "RBAC56E2E-" + uuid.uuid4().hex[:8]
    channel = ET.fromstring(b.channel_xml(cid, "rbac e2e UserRoles " + cid[:8]))
    script = USER_ROLES_SCRIPT
    for key, value in (("@ROLE@", json.dumps(role_name)), ("@ROLE_UPPER@", json.dumps(role_name.upper())),
                       ("@UID@", str(uid)), ("@NO_USER@", no_user), ("@MARK@", json.dumps(mark))):
        script = script.replace(key, value)
    channel.find("deployScript").text = script
    status, text = a.request("POST", "/channels", ET.tostring(channel, encoding="unicode"), accept="application/json")
    saved = status in (200, 201) and "true" in text
    results = {}
    if saved:
        status, text = b.deploy_channel(a, cid)
        r.check("UserRoles: the channel that calls it deploys", status in (200, 204), f"HTTP {status}: {text[:200]}")
        for _ in range(30):
            lines = [line for line in w.engine.log().splitlines() if mark + " " in line]
            if lines:
                results = dict(part.split("=", 1) for part in lines[-1].split(mark + " ", 1)[1].split(" || "))
                break
            time.sleep(1)
    r.check("UserRoles: the deploy script ran and reported", saved and results and "error" not in results,
            f"saved={saved} results={results}")
    wanted = {"ready": "true", "names_has_role": "true", "admin": admin_role["name"], "current_before": "null",
              "assign": "ASSIGNED", "assign_again": "ALREADY_ASSIGNED", "assign_missing": "NO_SUCH_ROLE",
              "assign_case": "NO_SUCH_ROLE", "current_after": role_name,
              "assign_unknown": "java.lang.IllegalArgumentException", "last_admin": "LAST_ADMIN",
              "admin_after": admin_role["name"]}
    labels = {"ready": "isReady is true", "names_has_role": "roleNames lists the role",
              "admin": "adminRoleName is the admin role", "current_before": "currentRoleName is null with no role",
              "assign": "assign gives the role", "assign_again": "assigning it again changes nothing",
              "assign_missing": "a name no role has is NO_SUCH_ROLE",
              "assign_case": "the name in other letter case is NO_SUCH_ROLE",
              "current_after": "currentRoleName is the new role",
              "assign_unknown": "a user id the engine doesn't have throws IllegalArgumentException",
              "last_admin": "moving the last admin off is LAST_ADMIN",
              "admin_after": "and the last admin keeps the admin role"}
    for key, value in wanted.items():
        r.check("UserRoles: " + labels[key], results.get(key) == value, f"got {results.get(key)!r}")
    r.check("UserRoles: the user holds the role over REST too", (b.user_role(a, uid) or {}).get("id") == rid)
    expect(r, "UserRoles: right after, the same session is allowed server settings", session, "GET",
           "/server/settings", (200,))
    events = [e for e in b.plugin_events(a, "rbac e2e caller") if e.get("Assigned by plugin") == "rbac e2e caller"]
    r.check("UserRoles: one audit event, naming the user, the role and the plugin",
            len(events) == 1 and events[0].get("User ID") == str(uid)
            and events[0].get("Username") == "rbac-e2e-pluginuser" and events[0].get("Role") == role_name
            and events[0].get("Action") == "Assigned", f"{events}")

    undeployed = b.undeploy_channel(a, cid)[0] if saved else None
    deleted = b.delete_channel(a, cid)[0] if saved else None
    restored = [b.assign_role(a, other, admin_role["id"])[0] for other in others]
    unassigned, _ = b.remove_role(a, uid)
    gone, _ = b.delete_role(a, rid)
    r.check("UserRoles: its channel, role and assignments are put back",
            all(s in (200, 204) for s in (undeployed, deleted, unassigned, gone, *restored)),
            f"undeploy {undeployed}, delete channel {deleted}, admins back {restored}, "
            f"unassign {unassigned}, delete role {gone}")


def user_preferences(r, w):
    """A user's preferences: their own for any role, another user's only with manageUsers. rbac decides this itself,
    whatever the engine labels, and a write it refuses changes nothing. The engine asks rbac even for a user's own
    preferences (measured on OIE 4.7.0), so the own-preference checks fail if rbac's own-account check stops
    covering them."""
    viewer, every = w.users["viewer"], w.users["every-permission"]
    own, admin_id = w.ids["viewer"], "1"
    expect(r, "preferences: read-only reads its own preferences", viewer, "GET", f"/users/{own}/preferences", (200,))
    expect(r, "preferences: read-only writes its own preference", viewer, "PUT", f"/users/{own}/preferences/rbac-e2e",
           (200, 204), body="own", content_type="text/plain")
    status, text = viewer.request("GET", f"/users/{own}/preferences/rbac-e2e", accept="text/plain")
    r.check("preferences: read-only's own preference reads back", status == 200 and text.strip() == "own",
            f"HTTP {status}: {text[:100]}")
    expect(r, "preferences: read-only is refused another user's preferences", viewer, "GET",
           f"/users/{admin_id}/preferences", (403,), missing("manageUsers"))
    expect(r, "preferences: read-only is refused writing another user's preference", viewer, "PUT",
           f"/users/{admin_id}/preferences/rbac-e2e", (403,), missing("manageUsers"), body="other",
           content_type="text/plain")
    status, text = w.api.request("GET", f"/users/{admin_id}/preferences/rbac-e2e", accept="text/plain")
    r.check("preferences: the refused write changed nothing", status in (200, 204) and text.strip() != "other",
            f"HTTP {status}: {text[:100]}")
    expect(r, "preferences: manageUsers reads another user's preferences", every, "GET",
           f"/users/{admin_id}/preferences", (200,))
    # The other two preference calls: all of a user's preferences at once (the body sent back as read), and the
    # login notification's acknowledgement.
    status, mine = viewer.request("GET", f"/users/{own}/preferences")
    r.check("preferences: read-only reads all its preferences to send back", status == 200, f"HTTP {status}")
    expect(r, "preferences: read-only writes its own preferences at once", viewer, "PUT", f"/users/{own}/preferences",
           (200, 204), body=mine)
    expect(r, "preferences: read-only is refused writing another user's preferences at once", viewer, "PUT",
           f"/users/{admin_id}/preferences", (403,), missing("manageUsers"), body=mine)
    expect(r, "preferences: read-only acknowledges its own login notification", viewer, "POST",
           f"/users/{own}/notificationAcknowledged", (200, 204))
    expect(r, "preferences: read-only is refused acknowledging another user's", viewer, "POST",
           f"/users/{admin_id}/notificationAcknowledged", (403,), missing("manageUsers"))


def unknown_operations(r, engine):
    """Every operation of rbac's own servlet and of Data Pruner has a permission; none may slip through
    rbac's allow-unknown fallback."""
    for plugin in (b.PLUGIN_NAME, "Data Pruner"):
        lines = [line for line in engine.log().splitlines()
                 if "allowing unknown operation" in line and f"'{plugin}#" in line]
        r.check(f"rbac has a permission for every {plugin} operation used", not lines, " | ".join(lines[:3]))
