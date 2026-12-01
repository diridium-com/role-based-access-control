# SPDX-FileCopyrightText: Copyright 2026 Diridium Technologies Inc.
# SPDX-License-Identifier: MPL-2.0

"""End-to-end tests: the rbac zip installed into the released OIE engine through its own installer, on a real
database, driven over the engine's REST API as real logged-in users.

    python3 e2e/run.py --db postgres --zip package/target/rbac-<version>.zip \\
        --tarball oie_unix_4_7_0.tar.gz --work /tmp/rbac-e2e-1

Databases: derby, postgres, mysql, sqlserver (jTDS driver), sqlserver-ms (Microsoft driver), oracle.
Needs Java 17 or later (JAVA_HOME or --java-home) for the engine, and Docker for every database but Derby.
--work must not exist yet; the run leaves each scenario's logs there, and the engine copy itself only when the
scenario failed (or with --keep-engines).

Scenarios: fresh (every feature, with controls), one upgrade per entry in upgrade-sources.txt, and uninstall.
An upgrade from a release built for an older engine starts on that engine, whose tarball engines.txt names,
and upgrades the engine before installing the zip under test. Each download is checked against its pinned
SHA-256.

--label-as VERSION installs a copy of the zip under test whose plugin.xml says mirthVersion VERSION, for
a release built for an engine that isn't published yet: CI then runs it on the engine it compiles
against (the POM's mc.version). The releases the upgrades start from are installed as published. The
summary says which zip was relabelled.
Exit status 1 if any check failed.
"""

import argparse
import hashlib
import os
import shutil
import sys
import time
import traceback
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import scenarios  # noqa: E402
from databases import KINDS, Database  # noqa: E402
from engine import Engine, mirth_version, relabel, unpack  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def sources(name):
    """The lines of a sources file: (version, SHA-256, URL) each."""
    found = []
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                version, digest, url = line.split()
                found.append((version, digest, url))
    return found


def download(url, digest, dest):
    with urllib.request.urlopen(url, timeout=300) as resp:
        data = resp.read()
    got = hashlib.sha256(data).hexdigest()
    if got != digest:
        raise RuntimeError(f"{url}: SHA-256 {got} does not match the pinned {digest}")
    with open(dest, "wb") as f:
        f.write(data)
    return dest


def keep_logs_and_remove(home):
    """A passed scenario keeps only its engine's logs (mirth.log and the rolled parts, the console captures)
    beside where the copy was, and the copy itself goes: about 2.6 GB per scenario."""
    kept = home + "-logs"
    os.makedirs(kept)
    logs = os.path.join(home, "logs")
    if os.path.isdir(logs):
        for entry in os.listdir(logs):
            shutil.move(os.path.join(logs, entry), kept)
    for entry in os.listdir(home):
        if entry.startswith("console-") and entry.endswith(".log"):
            shutil.move(os.path.join(home, entry), kept)
    shutil.rmtree(home)
    print(f"REMOVED engine copy {home}; its logs are in {kept}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", required=True, choices=KINDS)
    parser.add_argument("--zip", required=True, help="the plugin zip under test")
    parser.add_argument("--tarball", required=True, help="the OIE distribution, oie_unix_<version>.tar.gz")
    parser.add_argument("--work", required=True, help="a directory that does not exist yet")
    parser.add_argument("--java-home", default=os.environ.get("JAVA_HOME"))
    parser.add_argument("--scenarios", default="all", help="comma separated: fresh, upgrade-<version>, uninstall")
    parser.add_argument("--label-as", help="install the zips relabelled for this engine version")
    parser.add_argument("--keep-engines", action="store_true",
                        help="keep every scenario's engine copy; without it a passed scenario keeps only its logs")
    args = parser.parse_args()

    plan = [("fresh", scenarios.fresh, {})]
    for version, digest, url in sources("upgrade-sources.txt"):
        plan.append((f"upgrade-{version}", scenarios.upgrade, {"arg": "old_zip", "digest": digest, "url": url,
                                                               "file": f"rbac-{version}.zip"}))
    plan.append(("uninstall", scenarios.uninstall, {}))
    if args.scenarios != "all":
        wanted = set(args.scenarios.split(","))
        unknown = wanted - {p[0] for p in plan}
        if unknown:
            # A mistyped name would otherwise run nothing and exit 0.
            parser.error(f"unknown scenario(s) {', '.join(sorted(unknown))}; known: {', '.join(p[0] for p in plan)}")
        plan = [p for p in plan if p[0] in wanted]
    os.makedirs(args.work)
    os.makedirs(os.path.join(args.work, "downloads"))
    os.makedirs(os.path.join(args.work, "relabelled"))
    relabelled = []

    def labelled(zip_path, role):
        """The zip itself, or with --label-as a copy relabelled for that engine version. Each copy is named for
        its role, and relabel() refuses to overwrite, so an older release with the same file name as the zip
        under test can never replace it."""
        built_for = mirth_version(zip_path)
        # Only the zip under test is relabelled: an older release in an upgrade scenario runs on the engine it
        # was built for (e2e/engines.txt), so relabelling it would skip the engine upgrade the scenario tests.
        if role != "new" or not args.label_as or built_for == args.label_as:
            return zip_path
        relabelled.append(f"{os.path.basename(zip_path)} (built for OIE {built_for})")
        return relabel(zip_path, args.label_as,
                       os.path.join(args.work, "relabelled", f"{role}-{os.path.basename(zip_path)}"))

    pristine = unpack(args.tarball, os.path.join(args.work, "pristine"))
    new_zip = labelled(os.path.abspath(args.zip), "new")
    new_version = mirth_version(new_zip)
    older_engines = {version: (digest, url) for version, digest, url in sources("engines.txt")}
    older_pristines = {}

    def older_pristine(version):
        if version not in older_pristines:
            if version not in older_engines:
                raise RuntimeError(f"no tarball for OIE {version} in e2e/engines.txt")
            digest, url = older_engines[version]
            tarball = download(url, digest, os.path.join(args.work, "downloads", os.path.basename(url)))
            older_pristines[version] = unpack(tarball, os.path.join(args.work, f"pristine-{version}"))
        return older_pristines[version]

    db = Database(args.db)
    reports = []
    started = time.time()
    try:
        db.start()
        for name, fn, extra in plan:
            report = scenarios.Report(name)
            reports.append(report)
            print(f"==== {name} on {args.db}", flush=True)
            engines = []
            try:
                kwargs = {"new_zip": new_zip}
                if "url" in extra:
                    kwargs[extra["arg"]] = labelled(download(extra["url"], extra["digest"], os.path.join(
                        args.work, "downloads", extra["file"])), extra["arg"].split("_")[0])
                dbname = "rbac_" + name.replace("-", "_").replace(".", "_")
                settings = db.create(dbname)
                first, home = pristine, os.path.join(args.work, name, "oie")
                old_version = mirth_version(kwargs["old_zip"]) if "old_zip" in kwargs else new_version
                if old_version != new_version:
                    report.note("engines", f"the old release ran on OIE {old_version}, upgraded to {new_version}")
                    first = older_pristine(old_version)

                    def upgrade_engine(old, home=home):
                        engines.append(old.upgrade_to(pristine, home))
                        return engines[-1]
                    kwargs["upgrade_engine"] = upgrade_engine
                    home = os.path.join(args.work, name, f"oie-{old_version}")
                engines.append(Engine(first, home, args.java_home))
                engines[0].configure(settings)
                fn(report, engines[0], db, dbname, **kwargs)
            except Exception as e:  # a scenario that dies is a failure, and the next one still runs
                traceback.print_exc()
                report.check("scenario ran to the end", False, f"{type(e).__name__}: {e}")
            finally:
                for engine in engines:
                    engine.stop()
                if report.failed or args.keep_engines:
                    for engine in engines:
                        print(f"KEPT [{name}] engine copy {engine.home}", flush=True)
                else:
                    for engine in engines:
                        try:
                            keep_logs_and_remove(engine.home)
                        except OSError as e:  # the run goes on; the copy is just left behind
                            print(f"WARN [{name}] could not remove the engine copy {engine.home}: {e}", flush=True)
    finally:
        db.stop()

    failed = sum(len(r.failed) for r in reports)
    lines = [f"## rbac e2e: {args.db}", "", "| Scenario | Passed | Failed |", "|---|---|---|"]
    lines += [f"| {r.scenario} | {r.passed} | {len(r.failed)} |" for r in reports]
    if relabelled:
        lines.append(f"\nRelabelled to OIE {args.label_as} for this run, plugin.xml only: {', '.join(relabelled)}\n")
    for r in reports:
        lines += [f"- FAIL [{r.scenario}] {name}" for name in r.failed]
        lines += [f"- NOTE [{r.scenario}] {note}" for note in r.notes]
    lines.append(f"\n{int(time.time() - started)} s")
    print("\n".join(lines), flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
