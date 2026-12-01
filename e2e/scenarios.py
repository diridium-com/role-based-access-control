# SPDX-FileCopyrightText: Copyright 2026 Diridium Technologies Inc.
# SPDX-License-Identifier: MPL-2.0

"""The scenarios. Each one gets its own new database and a freshly unpacked engine.

A check that fails is a FAIL and fails the run. A NOTE records something without judging it.
"""

import hashlib
import os
import re
import xml.etree.ElementTree as ET
import zipfile

import checks as k
import engine as eng
import rbac as b
import transfer_checks as tk
from oie import Api

PASSWORD = "Rbac-e2e-" + b.new_id()[:12] + "!"
# The schema version each release in upgrade-sources.txt leaves behind, and the latest one. A release added there
# without an entry here fails the upgrade's schema-step check.
SCHEMA_LEFT_BY = {"1.1.2": 2, "1.1.3": 2, "1.1.4": 2, "1.2.0": 2, "1.3.0": 4}
LATEST_SCHEMA = k.LATEST_SCHEMA
# rbac writes these at WARN on purpose: every refusal, the blocked deletion of the last admin user, the made-up grant
# the unregistered-grant check gives a role, and, on an engine that doesn't label them, the operations the label checks
# call as a role without the label's permission.
EXPECTED_WARN = (r"RBAC: User \d+ denied for operation", r"RBAC: blocked deletion of the last admin user",
                 r"RBAC: role 'rbac e2e unregistered' holds the permission 'rbac e2e unregistered permission'",
                 r"RBAC: allowing unknown operation '(" + "|".join(re.escape(op) for op in k.LABEL_PROBE_OPERATIONS)
                 + r")'")


class Report:
    def __init__(self, scenario):
        self.scenario = scenario
        self.passed = 0
        self.failed = []
        self.notes = []

    def check(self, name, ok, detail=""):
        if ok:
            self.passed += 1
        else:
            self.failed.append(name)
        print(f"{'PASS' if ok else 'FAIL'} [{self.scenario}] {name}" + (f"  [{detail}]" if detail and not ok else ""),
              flush=True)
        return ok

    def note(self, name, value):
        self.notes.append(f"{name}: {value}")
        print(f"NOTE [{self.scenario}] {name}: {value}", flush=True)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def zip_versions(zip_path):
    """(pluginVersion, mirthVersion) from the zip's plugin.xml."""
    with zipfile.ZipFile(zip_path) as z:
        root = ET.fromstring(z.read("rbac/plugin.xml"))
    return root.findtext("pluginVersion"), root.findtext("mirthVersion")


def check_server_jar(r, engine, zip_path):
    """The installed server jar must be the zip's, and the only one (an upgrade must not leave the old one)."""
    with zipfile.ZipFile(zip_path) as z:
        name = next(n for n in z.namelist() if re.search(r"rbac-server-[^/]*\.jar$", n))
        want = sha256(z.read(name))
    files = engine.extension_files(b.PLUGIN_PATH) or []
    jars = [f for f in files if f.startswith("rbac-server-")]
    got = None
    if len(jars) == 1:
        with open(os.path.join(engine.home, "extensions", b.PLUGIN_PATH, jars[0]), "rb") as f:
            got = sha256(f.read())
    r.check(f"installed server jar is {os.path.basename(name)} and the only one",
            jars == [os.path.basename(name)] and got == want, f"found {jars}")


def check_java(r, engine):
    """The engine logs the JVM it runs on at startup; it must be the one --java-home named, not whichever java
    the PATH found first."""
    if not engine.java_home:
        return
    expected = eng.java_version(engine.java_home)
    running = [line for line in engine.log().splitlines() if "Running " in line and " on " in line]
    r.check(f"the engine runs on the Java of --java-home ({expected})",
            any(f" {expected} on " in line for line in running), running[-1] if running else "no startup line found")


def install_and_restart(r, engine, api, zip_path, check_loaded=True):
    ok, detail = b.install(api, zip_path)
    r.check(f"install {os.path.basename(zip_path)}", ok, detail)
    api = engine.restart()
    check_server_jar(r, engine, zip_path)
    if check_loaded:
        check_plugin_loaded(r, api, zip_path)
    return api


def check_plugin_loaded(r, api, zip_path):
    meta = b.plugin_meta(api)
    r.check(f"the engine loaded rbac {'/'.join(zip_versions(zip_path))} (version/engine)", meta == zip_versions(zip_path),
            str(meta))


def check_logs(r, engine, allowed=(), where=""):
    """allowed: regular expressions for ERROR and WARN lines this scenario causes on purpose."""
    for level in ("ERROR", "WARN"):
        lines = [line for line in engine.plugin_log_lines(level)
                 if not any(re.search(p, line) for p in (*EXPECTED_WARN, *allowed))]
        r.check(f"no unexpected {level} lines from rbac in mirth.log{where}", not lines, " | ".join(lines[:3]))


def login(engine, name):
    session = Api(engine.port, name, PASSWORD)
    session.login(wait=60)
    return session


def check_tables(r, db, dbname, want, where=""):
    tables = db.plugin_table_count(dbname)
    if tables is not None:
        r.check(f"{where}{want} of rbac's four tables exist", tables == want, f"found {tables}")


def check_schema_version(r, db, dbname, where=""):
    version = db.schema_version(dbname)
    if version is not None or db.kind != "derby":
        r.check(f"{where}schema_version is {LATEST_SCHEMA} in CONFIGURATION", version == LATEST_SCHEMA,
                f"found {version}")


# ---------- fresh install: every feature

def fresh(r, engine, db, dbname, new_zip, **_):
    api = engine.start()
    check_java(r, engine)
    early = {key: b.create_user(api, "rbac-e2e-" + key, PASSWORD) for key in ("early-1", "early-2")}
    api = install_and_restart(r, engine, api, new_zip)
    w = k.world(engine, api, PASSWORD)
    admin_role = k.seeding(r, w, db, dbname, [("rbac-e2e-" + key, uid) for key, uid in early.items()])
    if admin_role is None:
        return

    for key in ("A", "A2", "B", "B2"):
        cid = b.new_id()
        ok, detail = b.create_channel(api, cid, f"rbac e2e {key}")
        r.check(f"create channel {key}", ok, detail)
        w.channels[key] = cid
    w.roles = {
        "viewer": b.create_role(api, "e2e read-only", ["viewChannels", "viewDashboard"]),
        "channel-a": b.create_role(api, "e2e channels A and A2 only", ["viewChannels", "viewDashboard", "manageChannels"],
                                   [w.channels["A"], w.channels["A2"]]),
        "role-viewer": b.create_role(api, "e2e view roles", ["View Roles"]),
        "role-manager": b.create_role(api, "e2e manage roles", ["View Roles", "Manage Roles"]),
        "pruner-view": b.create_role(api, "e2e Data Pruner view", ["View Settings"]),
        "pruner-all": b.create_role(api, "e2e Data Pruner view and start", ["View Settings", "Start / Stop"]),
        "every-permission": b.create_role(api, "e2e every permission", sorted(b.available_permissions(api))),
    }
    for key, uid in early.items():
        k.add_user(w, key, uid=uid)
    for key in ("viewer", "channel-a", "role-viewer", "role-manager", "pruner-view", "pruner-all", "every-permission"):
        k.add_user(w, key, key)
    k.add_user(w, "no-role")

    k.role_crud(r, w)
    k.admin_floor(r, w, admin_role)
    k.matrix(r, w)
    k.data_pruner(r, w)
    k.plugin_settings(r, w)
    tk.export_import(r, w, db.server)
    k.cache(r, w)
    k.labelled_operations(r, w)
    k.user_preferences(r, w)
    k.unsafe_names(r, w)
    k.unregistered_grant(r, w)
    k.orphaned_permissions(r, w)
    k.user_roles(r, w)
    k.unknown_operations(r, engine)

    # Deleting an engine user: the engine tells no plugin, but it asks rbac to authorize the delete first, so
    # rbac removes the user's assignment row on the next request it authorizes (DeletedUserCleanup).
    orphan = b.create_user(api, "rbac-e2e-orphan", PASSWORD)
    b.assign_role(api, orphan, w.roles["viewer"])
    log_len = len(engine.log())
    status, _ = api.request("DELETE", f"/users/{orphan}")
    r.check("a user holding a role can be deleted", status in (200, 204), f"HTTP {status} {api.reason}")
    b.roles(api)  # any authorized request after the delete
    rows = db.user_role_rows(dbname, orphan)
    if rows is not None:
        r.check("on the next request after the delete, the deleted user's rbac_user_role row is gone", rows == 0,
                f"found {rows}")
    r.check("on the next request after the delete, the deleted user has no role", b.user_role(api, orphan) is None)
    r.check("mirth.log: the delete names the user and the role",
            "RBAC maintenance: user 'rbac-e2e-orphan' was deleted, removed the assignment to role 'e2e read-only'."
            in engine.log()[log_len:], engine.log()[log_len:][-1500:])

    # Deleting a channel: the engine tells rbac (RbacChannelPlugin.remove), which removes the restriction rows that
    # name it at that moment and leaves each role restricted, to no channel if none is left.
    gone = b.new_id()
    ok, detail = b.create_channel(api, gone, "rbac e2e gone")
    r.check("create channel gone", ok, detail)
    sweep_both = b.create_role(api, "e2e sweep A and gone", ["viewChannels"], [w.channels["A"], gone])
    sweep_only = b.create_role(api, "e2e sweep gone only", ["viewChannels"], [gone])
    w.roles["sweep-only"] = sweep_only
    k.add_user(w, "sweep-only", "sweep-only")
    log_len = len(engine.log())
    status, _ = api.request("DELETE", f"/channels/{gone}")
    r.check("a channel a role is restricted to can be deleted", status in (200, 204), f"HTTP {status} {api.reason}")
    trimmed = b.roles(api)
    r.check("on the delete, the role that keeps another channel loses only the deleted one, and stays restricted",
            trimmed[sweep_both]["channelIds"] == {w.channels["A"]} and trimmed[sweep_both]["restricted"] is True,
            str(trimmed.get(sweep_both)))
    r.check("on the delete, the role whose only channel it was is restricted to no channel",
            trimmed[sweep_only]["channelIds"] == set() and trimmed[sweep_only]["restricted"] is True,
            str(trimmed.get(sweep_only)))
    deleted_log = engine.log()[log_len:]
    r.check("mirth.log: the delete names each role it trimmed",
            "RBAC maintenance: channel 'rbac e2e gone' was deleted, removed its restriction from role"
            " 'e2e sweep A and gone'." in deleted_log
            and "RBAC maintenance: channel 'rbac e2e gone' was deleted, removed its restriction from role"
                " 'e2e sweep gone only'. Role 'e2e sweep gone only' now has no channels." in deleted_log,
            deleted_log[-1500:])
    status, ids = b.channel_ids(w.users["sweep-only"])
    r.check("a user whose role is restricted to no channel sees no channel, without a restart",
            status == 200 and ids == set(), f"HTTP {status}: {ids}")
    status, text = b.export_roles(api)
    plan = b.parse_import(b.import_roles(api, text)[1]) if status == 200 else {"rows": {}}
    r.check("a same-engine export and import finds every role unchanged",
            status == 200 and plan["rows"] and all(row["action"] == "UNCHANGED" for row in plan["rows"].values()),
            str({n: row["action"] for n, row in plan["rows"].items()}))
    # A row left by a channel deleted while rbac was not loaded: planted by SQL, swept at the next start.
    planted = db.plant_role_channel(dbname, sweep_only, gone)

    # RbacChannelPlugin removed the restrictions to the channels earlier checks deleted (A2 in the channel-limited
    # bulk remove) at delete time, so every role is expected back exactly as it is now.
    before_roles = b.roles(api)
    before_users = {key: (b.user_role(api, uid) or {}).get("id") for key, uid in w.ids.items()}
    log_len = len(engine.log())
    api = engine.restart()
    after = engine.log()[log_len:]
    now_roles = b.roles(api)
    if planted:
        r.check("after a restart, the sweep removed the planted row and left the role restricted to no channel",
                now_roles[sweep_only]["channelIds"] == set() and now_roles[sweep_only]["restricted"] is True,
                str(now_roles.get(sweep_only)))
        r.check("mirth.log: the sweep names the role it trimmed",
                "RBAC maintenance: removed 1 reference to a deleted channel from role 'e2e sweep gone only'. Role"
                " 'e2e sweep gone only' now has no channels." in after, after[-1500:])
    else:
        r.note("startup sweep", "not exercised on Derby: a stale row can't be planted in the embedded database")
        r.check("after a restart, nothing was left for the sweep", "RBAC maintenance" not in after,
                after[-1500:])
    status, ids = b.channel_ids(login(engine, "rbac-e2e-sweep-only"))
    r.check("after a restart, a user whose role is restricted to no channel still sees no channel",
            status == 200 and ids == set(), f"HTTP {status}: {ids}")
    before_roles = {rid: role for rid, role in before_roles.items() if rid not in (sweep_both, sweep_only)}
    r.check("after a restart, the deleted user's role assignment is gone", b.user_role(api, orphan) is None)
    rows = db.user_role_rows(dbname, orphan)
    if rows is not None:
        r.check("after a restart, the deleted user's rbac_user_role row is gone", rows == 0, f"found {rows}")
    other_roles = {rid: role for rid, role in b.roles(api).items() if rid not in (sweep_both, sweep_only)}
    r.check("after a restart, every other role is unchanged",
            other_roles == before_roles,
            str({rid: (before_roles.get(rid), other_roles.get(rid)) for rid in set(before_roles) | set(other_roles)
                 if before_roles.get(rid) != other_roles.get(rid)}))
    after_users = {key: (b.user_role(api, uid) or {}).get("id") for key, uid in w.ids.items()}
    r.check("after a restart, every user keeps its role", after_users == before_users, f"{before_users} -> {after_users}")
    r.check("after a restart, no schema step ran", "Applying RBAC schema" not in after)
    check_schema_version(r, db, dbname, "after a restart: ")
    k.expect(r, "after a restart, read-only is still refused server settings", login(engine, "rbac-e2e-viewer"),
             "GET", "/server/settings", (403,), k.missing("viewServerSettings"))
    check_logs(r, engine)


# ---------- upgrade from a published release

def upgrade(r, engine, db, dbname, new_zip, old_zip, upgrade_engine=None, **_):
    api = engine.start()
    early = b.create_user(api, "rbac-e2e-early-1", PASSWORD)
    # Whether the old release is loaded is read after the lockout check: reading it needs admin to get in.
    api = install_and_restart(r, engine, api, old_zip, check_loaded=False)
    old_version = zip_versions(old_zip)[0]

    status, _ = api.request("GET", b.RBAC + "/roles")
    locked = status == 403
    if not locked:
        check_plugin_loaded(r, api, old_zip)
    if locked:
        # Measured 2026-10-25: 1.1.2 can't create its admin role on Oracle (issue #10), so every user is refused.
        known = old_version == "1.1.2" and db.kind == "oracle"
        r.check("the old release locks admin out only in the known case, 1.1.2 on Oracle", known,
                f"HTTP {status} {api.reason}")
        r.note("old release", f"{old_version} on {db.kind} left no admin role; admin is refused ({api.reason}). "
                              "Nothing is set up on it; the check is that the new release recovers")
        snapshot = users = None
    else:
        channel = b.new_id()
        ok, detail = b.create_channel(api, channel, "rbac e2e upgrade A")
        r.check("create channel A on the old release", ok, detail)
        rid = b.create_role(api, "e2e upgrade channel A", ["viewChannels", "viewDashboard"], [channel])
        viewer = b.create_user(api, "rbac-e2e-viewer", PASSWORD)
        b.assign_role(api, viewer, rid)
        snapshot = b.roles(api)
        users = {uid: (b.user_role(api, uid) or {}).get("id") for uid in ("1", early, viewer)}
        api = engine.restart()
        r.check("the old release keeps its roles across a restart", b.roles(api) == snapshot)

    old_engine, skipped = engine, []
    if upgrade_engine:
        engine.stop()
        engine = upgrade_engine(engine)
        api = engine.start()
        meta = b.plugin_meta(api)
        r.check("on the new engine, the old release is not loaded (it is built for the old engine)", meta is None,
                str(meta))
        # Control: the old release is still installed under the upgraded engine, which skips it.
        skipped = [line for line in engine.plugin_log_lines("ERROR") if "is not compatible" in line]
        r.check("after the engine upgrade: the engine skipped the old release", len(skipped) == 1,
                f"{len(skipped)} 'is not compatible' lines")
        if not locked:
            status, _ = login(engine, "rbac-e2e-viewer").request("GET", "/server/settings")
            r.note("while rbac is unloaded", f"a read-only user gets HTTP {status} for server settings "
                                             "(the engine's allow-all fallback)")

    log_len = len(engine.log())
    api = install_and_restart(r, engine, api, new_zip)
    after = engine.log()[log_len:]
    admin_role = b.admin_role(api)
    r.check("the new release has exactly one admin role", admin_role is not None, str(b.roles(api)))
    if locked:
        r.check("the new release created the admin role the old one couldn't", "Created admin role" in after)
        for name, uid in (("admin", "1"), ("rbac-e2e-early-1", early)):
            got = b.user_role(api, uid)
            r.check(f"{name} holds the admin role again", admin_role and got and got["id"] == admin_role["id"], str(got))
    else:
        # The upgrade runs every schema step after the one the old release left: v3 converts SQL Server's text columns
        # to NVARCHAR (on SQL Server only), and v4 adds the restricted column and sets it for the roles that have
        # channel rows. Releases up to 1.2.0 left version 2; 1.3.0 left 4, so upgrading from it runs none.
        steps = re.findall(r"Applying RBAC schema (v\d)", after)
        left = SCHEMA_LEFT_BY.get(old_version, 0)
        want = [f"v{n}" for n in range(left + 1, LATEST_SCHEMA + 1) if n != 3 or db.server == "sqlserver"]
        r.check(f"the upgrade ran schema steps {want}", steps == want, f"ran {steps}")
        now = b.roles(api)
        others = {rid: role for rid, role in snapshot.items() if not role["isAdmin"]}
        r.check("every non-admin role is kept as it was", {rid: now.get(rid) for rid in others} == others,
                f"{others} -> {now}")
        r.check("the role with channel rows is restricted and the others aren't",
                now.get(rid, {}).get("restricted") is True
                and all(role["restricted"] is False for rid2, role in now.items() if rid2 != rid), str(now))
        old_admin = next(role for role in snapshot.values() if role["isAdmin"])
        r.check("the admin role is kept, flagged, with at least its permissions",
                admin_role and admin_role["id"] == old_admin["id"]
                and admin_role["permissions"] >= old_admin["permissions"], str(admin_role))
        now_users = {uid: (b.user_role(api, uid) or {}).get("id") for uid in users}
        r.check("every user keeps its role", now_users == users, f"{users} -> {now_users}")
        viewer = login(engine, "rbac-e2e-viewer")
        k.expect(r, "after the upgrade, the channel-limited user is still refused server settings", viewer, "GET",
                 "/server/settings", (403,), k.missing("viewServerSettings"))
        status, ids = b.channel_ids(viewer)
        r.check("after the upgrade, the channel-limited user still sees only its channel",
                status == 200 and ids == {channel}, f"HTTP {status}: {ids}")
        # Export and import on an engine upgraded from an older rbac: the old release's role goes out to a file and
        # comes back in with its channel.
        status, exported = b.export_roles(api, [rid])
        r.check("after the upgrade: the old release's role exports", status == 200, f"HTTP {status}: {exported[:200]}")
        b.delete_role(api, rid)
        status, body = b.import_roles(api, exported)
        plan = b.parse_import(body) if status == 200 else {"rows": {}, "token": None}
        row = plan["rows"].get("e2e upgrade channel A", {})
        status, body = b.import_roles(api, exported, dry_run=False, pick=[row.get("index", 0)], token=plan["token"])
        back = next((role for role in b.roles(api).values() if role["name"] == "e2e upgrade channel A"), {})
        r.check("after the upgrade: the old release's role imports back with its permissions and channel",
                status == 200 and row.get("action") == "CREATE" and back.get("channelIds") == {channel}
                and back.get("permissions") == snapshot[rid]["permissions"],
                f"HTTP {status}: {body[:200]}; planned {row}; now {back}")
    k.unicode_role_name(r, api, "after the upgrade: ")
    check_schema_version(r, db, dbname, "after the upgrade: ")
    # 1.1.2's failed seed on Oracle is the known defect above.
    seed_failure = (r"Failed to seed admin permissions; RBAC bootstrap is incomplete",) if locked else ()
    if upgrade_engine:
        check_logs(r, old_engine, allowed=seed_failure, where=" (old engine)")
    check_logs(r, engine, allowed=seed_failure + tuple(re.escape(line) for line in skipped))


# ---------- uninstall and reinstall

def uninstall(r, engine, db, dbname, new_zip, **_):
    api = engine.start()
    api = install_and_restart(r, engine, api, new_zip)
    rid = b.create_role(api, "e2e uninstall read-only", ["viewChannels"])
    viewer = b.create_user(api, "rbac-e2e-viewer", PASSWORD)
    b.assign_role(api, viewer, rid)
    check_tables(r, db, dbname, 4, "before the uninstall: ")
    # Controls for the 'gone' checks below: the same calls must see rbac while it is installed.
    r.check("rbac's extension folder exists before the uninstall", engine.extension_files(b.PLUGIN_PATH) is not None)
    k.expect(r, "before the uninstall, read-only is refused server settings", login(engine, "rbac-e2e-viewer"), "GET",
             "/server/settings", (403,), k.missing("viewServerSettings"))

    ok, detail = b.uninstall(api)
    r.check("uninstall rbac", ok, detail)
    api = engine.restart()
    r.check("rbac is not loaded after the uninstall", b.plugin_meta(api) is None)
    r.check("its extension folder is gone", engine.extension_files(b.PLUGIN_PATH) is None)
    check_tables(r, db, dbname, 0, "after the uninstall: ")
    if db.kind == "derby":
        r.note("schema_version after the uninstall", "not read for Derby (embedded in the engine)")
    else:
        leftover = db.schema_version(dbname)
        r.check("after the uninstall: the engine cleared schema_version from CONFIGURATION", leftover is None,
                f"found {leftover}")
    status, _ = login(engine, "rbac-e2e-viewer").request("GET", "/server/settings")
    r.note("after the uninstall", f"the former read-only user gets HTTP {status} for server settings "
                                  "(the engine's allow-all fallback)")

    log_len = len(engine.log())
    api = install_and_restart(r, engine, api, new_zip)
    after = engine.log()[log_len:]
    r.check("reinstall: the schema is created again", "Applying RBAC schema v1" in after)
    check_tables(r, db, dbname, 4, "reinstall: ")
    check_schema_version(r, db, dbname, "reinstall: ")
    now = b.roles(api)
    admin_role = b.admin_role(api)
    r.check("reinstall: only the seeded admin role exists", admin_role is not None and list(now) == [admin_role["id"]],
            str(now))
    got = b.user_role(api, viewer)
    r.check("reinstall: the former read-only user is in the admin role, like every existing user on a first install",
            admin_role and got and got["id"] == admin_role["id"], str(got))
    check_logs(r, engine)
