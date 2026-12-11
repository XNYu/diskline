import contextlib
import os
import subprocess
import tempfile
import time
import unicodedata
import unittest
from pathlib import Path
from unittest.mock import patch

import builds
import cleanup
import folders
import space
import storage

GIT_ENV = {
    "PATH": "/usr/bin:/bin",
    "HOME": os.environ.get("HOME", "/tmp"),
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
}
DAY = 86400
MiB = 2**20
# What a test creates carries ctime "now", so rules run 100 days ahead (as in
# test_targets): everything is untouched for that long unless set recent.
AHEAD = 100 * DAY

# One project per type: (folder, marker, outputs as name -> files inside,
# expected (type, tier) of each output).
TABLE = (
    ("rust", "Cargo.toml", {"target": ("debug/app",)}, ("Cargo", "safe")),
    ("maven", "pom.xml", {"target": ("classes/A.class",)}, ("Maven", "safe")),
    ("scala", "build.sbt", {"target": ("x",), "project/target": ("y",)}, ("sbt", "safe")),
    ("gradle", "build.gradle.kts", {".gradle": ("8.5/x",)}, ("Gradle", "safe")),
    ("gradle2", "settings.gradle", {"build": ("libs/a.jar",)}, ("Gradle", "review")),
    ("cmake", "CMakeLists.txt", {"cmake-build-debug": ("CMakeCache.txt",)}, ("CMake", "safe")),
    ("cmake2", "CMakeLists.txt", {"build": ("CMakeCache.txt", "a.o")}, ("CMake", "review")),
    ("swift", "Package.swift", {".build": ("debug/x",)}, ("Swift PM", "safe")),
    ("zig", "build.zig", {".zig-cache": ("o/x",), "zig-out": ("bin/app",)}, ("Zig", "safe")),
    ("flutter", "pubspec.yaml", {".dart_tool": ("x",)}, ("Dart", "safe")),
    ("flutter2", "pubspec.yaml", {"build": ("app/x",)}, ("Dart", "review")),
    ("elixir", "mix.exs", {"_build": ("dev/x",)}, ("Elixir", "safe")),
    ("elixir2", "mix.exs", {"deps": ("jason/mix.exs",)}, ("Elixir", "review")),
    ("haskell", "stack.yaml", {".stack-work": ("x",)}, ("Stack", "safe")),
    ("cabal", "app.cabal", {"dist-newstyle": ("cache/plan.json",)}, ("Cabal", "safe")),
    ("dotnet", "App.csproj", {"bin": ("Debug/App.dll",)}, (".NET", "review")),
    ("dotnet2", "Lib.fsproj", {"obj": ("project.assets.json",)}, (".NET", "review")),
    ("py", "pyproject.toml", {".mypy_cache": ("3.12/x",), ".pytest_cache": ("v/x",)}, ("Python", "safe")),
    ("py2", "requirements-dev.txt", {".venv": ("pyvenv.cfg", "lib/x.py")}, ("Python", "review")),
    ("py3", "tox.ini", {".tox": ("py312/x",), "venv": ("pyvenv.cfg",)}, ("Python", None)),
    ("web", "package.json", {".next": ("cache/x",), ".turbo": ("x",)}, ("JavaScript", "safe")),
    ("web2", "package.json", {"dist": ("main.js",), "out": ("index.html",)}, ("JavaScript", "review")),
    ("nuxt", "package.json", {".output": ("nitro.json",)}, ("JavaScript", "safe")),
    ("infra", "main.tf", {".terraform": ("providers/x",)}, ("Terraform", "review")),
    ("ios", "Podfile", {"Pods": ("Manifest.lock",)}, ("CocoaPods", "review")),
)
# py3 mixes tiers: .tox is safe, venv review.
MIXED = {".tox": "safe", "venv": "review"}


class BuildOutputTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.home = tmp / "home"
        self.home.mkdir()
        for module in (storage, cleanup):
            self.stack.enter_context(patch.object(module, "HOME", self.home))
            self.stack.enter_context(patch.object(module, "STATE", tmp / "state"))
        self.stack.enter_context(patch.object(space, "DATA", str(tmp)))
        self.stack.enter_context(patch("monitor.volume", return_value=(100, 50, 50)))
        self.now = int(time.time()) + AHEAD
        self.stack.enter_context(patch.object(folders, "clock", return_value=self.now))
        self.stack.enter_context(patch.object(folders, "open_files", return_value=set()))
        storage.initialize()

    # ---------- helpers ----------

    def make(self, rel, data=b"x" * 4096):
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def recent(self, path):
        ts = self.now - DAY
        os.utime(path, (ts, ts), follow_symlinks=False)

    def node(self, rel, size=64 * MiB):
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO node(path,parent,kind,bytes) VALUES(?,?,'d',?)",
                (space.home_key() + "/" + rel, None, size),
            )

    def project(self, rel, marker, outputs):
        """A project folder with its marker and recorded outputs. A Cargo
        target gets the CACHEDIR.TAG Cargo writes."""
        self.make(f"{rel}/{marker}", b"{}")
        self.make(f"{rel}/src/main.txt")
        for name, files in outputs.items():
            if marker == "Cargo.toml" and name == "target":
                files = ("CACHEDIR.TAG", *files)
            for f in files:
                self.make(f"{rel}/{name}/{f}")
            self.node(f"{rel}/{name}")
        return self.home / rel

    def git(self, repo, *args):
        return subprocess.run(
            ["/usr/bin/git", "-C", str(repo), *args],
            env=GIT_ENV,
            capture_output=True,
            check=True,
        ).stdout

    def repo(self, rel, *tracked, ignore=None):
        path = self.home / rel
        path.mkdir(parents=True, exist_ok=True)
        if ignore is not None:
            (path / ".gitignore").write_text(ignore)
        self.git(path, "init", "-q", "-b", "main")
        if tracked or ignore is not None:
            self.git(path, "add", *(tracked or (".gitignore",)))
            self.git(path, "commit", "-q", "-m", "one")
        return path

    def days(self, rule_id, days):
        rule = cleanup.get_rule(rule_id)
        return cleanup.save_rule(
            rule["name"], rule["scope"], days, rule["cap_mib"], 0, rule["id"], rule["version"]
        )

    def enable(self, rule_id):
        rule = cleanup.get_rule(rule_id)
        return cleanup.set_enabled(rule_id, rule["version"], True)

    def reasons(self, rule_id):
        """What a preview does with each folder: remove, shown (the other
        tier's, never removed) or why it is kept, in either tier."""
        report = cleanup.preview(rule_id)
        listed = {f["path"]: "remove" for f in report["folders"]}
        listed |= {f["path"]: "shown" for f in report["not_included"]}
        kept = report["skipped"] + report["not_included_skipped"]
        return listed | {s["path"]: s["reason"] for s in kept}

    # ---------- marker detection ----------

    def test_each_project_type_claims_its_outputs_with_a_tier(self):
        for rel, marker, outputs, _ in TABLE:
            self.project(f"code/{rel}", marker, outputs)
        listed = {
            folders.display(i["parts"]): (i["types"], i["tier"])
            for i in builds.claimed({})
        }
        expected = {}
        for rel, _, outputs, (kind, tier) in TABLE:
            for name in outputs:
                expected[f"~/code/{rel}/{name}"] = ([kind], tier or MIXED[name])
        self.assertEqual(listed, expected)
        # Every type of the table is covered once.
        self.assertEqual({k for *_, (k, _) in TABLE}, {t.name for t in builds.TYPES})

    def test_a_folder_is_output_only_next_to_its_marker_and_with_its_contents(self):
        # Generic names without a marker, or without what the tool writes inside.
        self.make("code/notes/build/plan.txt")
        self.node("code/notes/build")
        self.project("code/c", "CMakeLists.txt", {"build": ("handmade.txt",)})
        self.project("code/v", "pyproject.toml", {"venv": ("lib/x.py",)})
        self.project("code/n", "App.csproj", {"obj": ("x.cs",)})
        self.project("code/p", "Podfile", {"Pods": ("x",)})
        # Cargo's target holds CACHEDIR.TAG or .rustc_info.json, Maven's a
        # classes or maven-status folder with something in it.
        self.make("code/r/Cargo.toml", b"")
        self.make("code/r/target/debug/app")
        self.node("code/r/target")
        self.project("code/m", "pom.xml", {"target": ("notes.txt",)})
        (self.home / "code/m/target/classes").mkdir()
        # A marker that is a folder or a link does not count.
        self.make("code/d/Cargo.toml/x")
        self.make("code/d/target/CACHEDIR.TAG")
        self.node("code/d/target")
        self.make("code/l/real.toml", b"")
        (self.home / "code/l/Cargo.toml").symlink_to("real.toml")
        self.make("code/l/target/CACHEDIR.TAG")
        self.node("code/l/target")
        # In home itself there is no project.
        self.make("Cargo.toml", b"")
        self.make("target/CACHEDIR.TAG")
        self.node("target")
        self.assertEqual(builds.claimed({}), [])
        # What the tools write makes them outputs.
        self.make("code/r/target/.rustc_info.json")
        self.make("code/m/target/maven-status/compile/list.lst")
        self.assertEqual(
            sorted(folders.display(i["parts"]) for i in builds.claimed({})),
            ["~/code/m/target", "~/code/r/target"],
        )

    def test_places_never_cleaned_and_outputs_inside_others(self):
        for rel in (
            ".claude/worktrees/w",
            "Library/Application Support/App",
            "Applications/Tool.app/Contents",
            "code/app/node_modules/dep",
        ):
            self.project(rel, "package.json", {"dist": ("x.js",), ".next": ("x",)})
        # An output inside another output: Gradle's build holds a generated
        # package with its own package.json and dist.
        self.project("code/g", "build.gradle", {"build": ("x",)})
        self.make("code/g/build/gen/pkg/package.json", b"{}")
        self.make("code/g/build/gen/pkg/dist/a.js")
        self.node("code/g/build/gen/pkg/dist")
        self.assertEqual(
            [folders.display(i["parts"]) for i in builds.claimed({})], ["~/code/g/build"]
        )
        # The Python environment Diskline itself runs in is never an output.
        venv = self.project("code/tool", "pyproject.toml", {".venv": ("pyvenv.cfg",)}) / ".venv"
        self.assertIn("~/code/tool/.venv", [folders.display(i["parts"]) for i in builds.claimed({})])
        with patch.object(builds.sys, "prefix", str(venv)):
            self.assertNotIn(
                "~/code/tool/.venv", [folders.display(i["parts"]) for i in builds.claimed({})]
            )

    # ---------- tiers and opt-in ----------

    def test_safe_rule_removes_safe_outputs_and_only_shows_review_ones(self):
        self.project("code/py", "pyproject.toml", {".mypy_cache": ("a",), ".venv": ("pyvenv.cfg",)})
        self.project("code/rust", "Cargo.toml", {"target": ("a",)})
        self.days("build-outputs-review", 30)
        report = cleanup.preview("build-outputs")
        self.assertEqual(
            sorted(f["path"] for f in report["folders"]),
            ["~/code/py/.mypy_cache", "~/code/rust/target"],
        )
        self.assertEqual([f["path"] for f in report["not_included"]], ["~/code/py/.venv"])
        self.assertEqual(report["included_tiers"], ["safe"])
        self.assertEqual(
            {t: (v["folders"], v["included"]) for t, v in report["tiers"].items()},
            {"safe": (2, True), "review": (1, False)},
        )
        first = report["folders"][0]
        self.assertEqual(set(first), {"path", "bytes", "touched", "reason", "project", "types", "tier", "artifact"})
        # The review rule lists the same folders the other way round.
        review = cleanup.preview("build-outputs-review")
        self.assertEqual([f["path"] for f in review["folders"]], ["~/code/py/.venv"])
        self.assertEqual(len(review["not_included"]), 2)
        # Running the safe rule leaves the review tier alone; the review rule
        # is a separate opt-in.
        self.enable("build-outputs")
        cleanup.run_due(self.now)
        self.assertFalse((self.home / "code/py/.mypy_cache").exists())
        self.assertFalse((self.home / "code/rust/target").exists())
        self.assertTrue((self.home / "code/py/.venv/pyvenv.cfg").exists())
        for kept in ("code/py/pyproject.toml", "code/py/src/main.txt", "code/rust/Cargo.toml"):
            self.assertTrue((self.home / kept).exists(), kept)
        self.enable("build-outputs-review")
        cleanup.run_due(self.now)
        self.assertFalse((self.home / "code/py/.venv").exists())
        removed = [h["path"] for h in cleanup.history() if h["status"] == "removed"]
        self.assertEqual(
            sorted(removed), ["~/code/py/.mypy_cache", "~/code/py/.venv", "~/code/rust/target"]
        )
        self.assertEqual(os.listdir(storage.STATE / "pending-files"), [])

    def test_starter_rules_are_off_and_seeded_once_on_an_existing_database(self):
        seeded = {r["id"]: r for r in cleanup.rules() if r["scope"].startswith("build_outputs")}
        self.assertEqual(set(seeded), {"build-outputs", "build-outputs-review"})
        self.assertFalse(any(r["enabled"] for r in seeded.values()))
        self.assertEqual(
            (seeded["build-outputs"]["days"], seeded["build-outputs-review"]["days"]), (90, 180)
        )
        with storage.db() as conn:
            conn.execute("UPDATE setting SET value='4' WHERE key='rule_seed'")
            conn.execute("DELETE FROM rule WHERE id='build-outputs'")
            conn.execute("DELETE FROM rule WHERE id='build-outputs-review'")
        storage.initialize()
        self.assertEqual(
            {r["id"] for r in cleanup.rules() if r["scope"].startswith("build_outputs")},
            {"build-outputs", "build-outputs-review"},
        )
        rule = cleanup.get_rule("build-outputs")
        cleanup.delete_rule("build-outputs", rule["version"])
        storage.initialize()
        self.assertNotIn("build-outputs", {r["id"] for r in cleanup.rules()})

    # ---------- what keeps an output ----------

    def test_git_tracked_unignored_and_unknown_outputs_stay(self):
        # ~/.git (a dotfiles repository) does not track the projects below it.
        self.repo(".")
        self.project("code/tracked", "Cargo.toml", {"target": ("a",)})
        self.repo("code/tracked", "Cargo.toml", "target/a")
        self.project("code/ignored", "package.json", {"dist": ("a.js",), ".next": ("x",)})
        self.repo("code/ignored", ignore="dist/\n.next/\n")
        self.project("code/loose", "package.json", {"dist": ("a.js",), ".next": ("x",)})
        self.repo("code/loose", "package.json")
        self.project("code/broken", "Cargo.toml", {"target": ("a",)})
        (self.home / "code/broken/.git").mkdir()
        self.days("build-outputs-review", 30)
        self.assertEqual(
            self.reasons("build-outputs"),
            {
                "~/code/tracked/target": "Tracked by git",
                "~/code/broken/target": "Cannot check git",
                "~/code/ignored/.next": "remove",
                "~/code/ignored/dist": "shown",
                # Untracked but not ignored: fine for a safe output, not for a
                # generic folder that may hold hand-made files.
                "~/code/loose/.next": "remove",
                "~/code/loose/dist": "Not ignored by git",
            },
        )
        # The other tier's keep lines are reported apart from the rule's own.
        report = cleanup.preview("build-outputs")
        self.assertNotIn("~/code/loose/dist", [s["path"] for s in report["skipped"]])
        self.assertEqual(
            [s["path"] for s in report["not_included_skipped"]], ["~/code/loose/dist"]
        )

    def test_repositories_recent_changes_and_project_files_inside_stay(self):
        self.project("code/clone", "Cargo.toml", {"target": ("a",)})
        self.make("code/clone/target/dep/.git/HEAD", b"ref: refs/heads/main\n")
        self.project("code/edited", "Cargo.toml", {"target": ("a",)})
        self.recent(self.make("code/edited/target/debug/deep/x.o"))
        self.project("code/busy", "Cargo.toml", {"target": ("a",)})
        self.recent(self.make("code/busy/src/lib.rs"))
        self.project("code/lib", "package.json", {"dist": ("package.json", "index.js")})
        self.project("code/idle", "Cargo.toml", {"target": ("a",)})
        self.days("build-outputs-review", 30)
        self.assertEqual(
            self.reasons("build-outputs"),
            {
                "~/code/clone/target": "Holds a git repository",
                "~/code/lib/dist": "Holds a project file",
                "~/code/idle/target": "remove",
            },
        )
        self.assertEqual(cleanup.preview("build-outputs")["recent"], 2)

    def test_monorepo_activity_decides_for_every_project_inside(self):
        mono = self.repo("code/mono", ignore="target/\n.next/\n")
        self.project("code/mono/core", "Cargo.toml", {"target": ("a",)})
        self.project("code/mono/web", "package.json", {".next": ("x",)})
        busy = self.make("code/mono/docs/notes.md")
        self.recent(busy)
        report = cleanup.preview("build-outputs")
        self.assertEqual((report["folders"], report["recent"]), ([], 2))
        # A change inside a recorded output is that output's own, not the
        # project's: the other outputs of the repository still go.
        old = time.time() - DAY
        os.utime(busy, (old, old))
        self.recent(self.make("code/mono/web/.next/cache/new"))
        report = cleanup.preview("build-outputs")
        self.assertEqual([f["path"] for f in report["folders"]], ["~/code/mono/core/target"])
        self.assertEqual(report["folders"][0]["project"], "~/code/mono/core")
        os.utime(self.home / "code/mono/web/.next/cache/new", (old, old))
        # One run removes both: the repository is checked once, before its
        # first folder goes. The cutoff falls just after this setup, so the
        # removal itself (it changes the folder's own times) is a change.
        self.enable("build-outputs")
        time.sleep(1.2)
        cleanup.run_due(int(time.time()) + 90 * DAY)
        self.assertFalse((self.home / "code/mono/core/target").exists())
        self.assertFalse((self.home / "code/mono/web/.next").exists())
        self.assertTrue((mono / ".git/HEAD").exists())
        self.assertEqual(
            sorted(h["status"] for h in cleanup.history()), ["removed", "removed"]
        )

    def test_a_project_changed_after_the_preview_keeps_its_outputs(self):
        self.project("code/app", "Cargo.toml", {"target": ("a",)})
        rule = cleanup.get_rule("build-outputs")
        planned = folders.plan(rule, self.now, set())
        self.assertEqual(len(planned["folders"]), 1)
        self.recent(self.make("code/app/src/new.rs"))
        self.assertEqual(folders.apply(rule, planned["folders"][0], self.now, None, {}), "skipped")
        self.assertTrue((self.home / "code/app/target/a").exists())
        self.assertEqual(cleanup.history()[0]["reason"], "Project changed")

    # ---------- preview and MCP shapes ----------

    def test_preview_groups_outputs_by_project_with_tier_totals(self):
        self.project("code/app", "build.gradle", {".gradle": ("a",), "build": ("classes/B.class",)})
        self.project("code/app/ui", "package.json", {".turbo": ("c",)})
        self.project("code/tool", "Cargo.toml", {"target": ("d",)})
        self.make("code/tool/target/release/big", b"x" * 2 * MiB)
        self.days("build-outputs-review", 30)
        report = cleanup.preview("build-outputs")
        groups = [(g["path"], g["types"], [(f["name"], f["tier"], f["included"]) for f in g["folders"]]) for g in report["projects"]]
        self.assertEqual(
            groups,
            [
                ("~/code/tool", ["Cargo"], [("target", "safe", True)]),
                (
                    "~/code/app",
                    ["Gradle"],
                    sorted([(".gradle", "safe", True), ("build", "review", False)], key=lambda f: f[0]),
                ),
                ("~/code/app/ui", ["JavaScript"], [(".turbo", "safe", True)]),
            ],
        )
        app = report["projects"][1]
        self.assertEqual(app["bytes"], sum(f["bytes"] for f in app["folders"]))
        self.assertLess(app["included_bytes"], app["bytes"])
        self.assertEqual(report["tiers"]["safe"]["bytes"], report["bytes"])
        self.assertEqual(report["tiers"]["review"]["folders"], 1)

    def test_mcp_tools_carry_project_type_and_tier(self):
        import agent

        self.project("code/rust", "Cargo.toml", {"target": ("a",)})
        self.project("code/py", "pyproject.toml", {".venv": ("pyvenv.cfg",)})
        scopes = {s["id"]: s for s in agent.cleanup_rules()["scopes"]}
        safe, review = scopes["build_outputs"], scopes["build_outputs_review"]
        self.assertEqual((safe["tiers"], review["tiers"]), (["safe"], ["review"]))
        cargo = next(t for t in safe["project_types"] if t["type"] == "Cargo")
        self.assertEqual((cargo["markers"], cargo["folders"]), (["Cargo.toml"], ["target"]))
        self.assertNotIn("Cargo", [t["type"] for t in review["project_types"]])
        targets = {t["scope"]: t for t in agent.cleanup_targets()}
        self.assertEqual(
            {k: v["folders"] for k, v in targets["build_outputs"]["by_tier"].items()},
            {"safe": 1, "review": 1},
        )
        self.assertEqual(
            targets["build_outputs"]["paths"],
            [{"path": "~/code/rust/target", "bytes": 64 * MiB, "project": "~/code/rust", "types": ["Cargo"], "tier": "safe"}],
        )
        report = agent.preview_cleanup("build-outputs")
        self.assertIn("review_token", report)
        self.assertEqual({g["path"] for g in report["projects"]}, {"~/code/rust", "~/code/py"})
        self.assertEqual(report["not_included"][0]["tier"], "review")

    def test_project_survey_does_not_enter_pruned_outputs(self):
        self.make("p/src/a.txt")
        self.recent(self.make("p/out/inner/new.txt"))
        with cleanup.open_directory(("p",)) as fd:
            whole = folders.survey(fd, self.now - 30 * DAY, folders.Budget())
            pruned = folders.survey(
                fd, self.now - 30 * DAY, folders.Budget(), prune=frozenset({("out",)})
            )
        self.assertEqual((whole.state, pruned.state), ("recent", "old"))

    # ---------- review fixes ----------

    def test_review_outputs_outside_a_repository_need_what_their_tool_writes(self):
        # Folders of a person's that only share a name with an output.
        self.make("code/package.json", b"{}")
        self.make("code/out/photos/IMG_0001.jpg")
        self.make("code/out/notes.txt")
        self.node("code/out")
        self.project("tools", "MyTool.csproj", {"bin": ("handmade/script.sh",)})
        self.project("ex", "mix.exs", {"deps": ("my_fork/lib/a.ex",)})
        # A project one level further down is not looked for; the evidence
        # check keeps this one.
        self.project(
            "g", "settings.gradle", {"build": ("libs/a.jar", "sub/pkg/package.json", "sub/pkg/src/index.js")}
        )
        # What the tools write.
        self.project("ok/app", "App.csproj", {"bin": ("Debug/App.dll",)})
        self.project("ok/infra", "main.tf", {".terraform": ("providers/x",)})
        self.project("ok/jvm", "build.gradle", {"build": ("classes/A.class",)})
        self.project("ok/site", "package.json", {"out": ("_next/app.js",)})
        # In a repository that ignores it, git is the evidence.
        self.project("repo/ex", "mix.exs", {"deps": ("jason/mix.exs",)})
        self.repo("repo/ex", ignore="deps/\n")
        self.days("build-outputs-review", 30)
        self.assertEqual(
            self.reasons("build-outputs-review"),
            {
                "~/code/out": "No build files inside",
                "~/tools/bin": "No build files inside",
                "~/ex/deps": "Not in a git repository",
                "~/g/build": "No build files inside",
                "~/ok/app/bin": "remove",
                "~/ok/infra/.terraform": "remove",
                "~/ok/jvm/build": "remove",
                "~/ok/site/out": "remove",
                "~/repo/ex/deps": "remove",
            },
        )
        self.enable("build-outputs-review")
        cleanup.run_due(self.now)
        for kept in ("code/out/photos/IMG_0001.jpg", "tools/bin/handmade/script.sh", "ex/deps/my_fork/lib/a.ex", "g/build/sub/pkg/src/index.js"):
            self.assertTrue((self.home / kept).exists(), kept)
        for gone in ("ok/app/bin", "ok/infra/.terraform", "ok/jvm/build", "ok/site/out", "repo/ex/deps"):
            self.assertFalse((self.home / gone).exists(), gone)

    def test_an_output_holding_a_project_file_stays_in_either_tier(self):
        self.project("ws", "Cargo.toml", {"target": ("go.mod", "main.go")})
        self.project("mv", "pom.xml", {"target": ("classes/A.class", "Cargo.toml", "src/lib.rs")})
        self.project("dn", "App.csproj", {"bin": ("Debug/App.dll", "Tools.sln")})
        # In another case, or as a symbolic link, it is still a project file.
        self.project("lc", "Cargo.toml", {"target": ("cargo.toml", "src/lib.rs")})
        self.project("sl", "Cargo.toml", {"target": ("src/lib.rs",)})
        self.make("elsewhere/Cargo.toml", b"")
        (self.home / "sl/target/Cargo.toml").symlink_to(self.home / "elsewhere/Cargo.toml")
        # Next.js writes .next/package.json itself.
        self.project("web", "package.json", {".next": ("package.json", "cache/x")})
        self.days("build-outputs-review", 30)
        expected = {
            "~/ws/target": "Holds a project file",
            "~/mv/target": "Holds a project file",
            "~/dn/bin": "Holds a project file",
            "~/lc/target": "Holds a project file",
            "~/sl/target": "Holds a project file",
            "~/web/.next": "remove",
        }
        self.assertEqual(self.reasons("build-outputs"), expected)
        self.enable("build-outputs")
        cleanup.run_due(self.now)
        self.assertTrue((self.home / "ws/target/go.mod").exists())
        self.assertTrue((self.home / "mv/target/src/lib.rs").exists())
        self.assertTrue((self.home / "lc/target/src/lib.rs").exists())
        self.assertTrue((self.home / "sl/target/src/lib.rs").exists())
        self.assertFalse((self.home / "web/.next").exists())

    def test_places_never_cleaned_are_not_even_read(self):
        self.project("Library/Containers/com.x/Data/proj", "build.gradle", {"build": ("classes/x",)})
        self.project("Desktop/proj", "package.json", {"dist": ("x",)})
        self.project(".Trash/proj", "Cargo.toml", {"target": ("x",)})
        self.project("code/ok", "Cargo.toml", {"target": ("x",)})
        opened, real = [], cleanup.open_directory

        def spy(parts, *args, **kwargs):
            opened.append(tuple(parts))
            return real(parts, *args, **kwargs)

        with patch.object(cleanup, "open_directory", spy):
            found = builds.claimed({})
            for key in ("build_outputs", "build_outputs_review"):
                builds.target(key, cleanup.SCOPES[key])
                cleanup.preview(key.replace("_", "-"))
        self.assertEqual([folders.display(i["parts"]) for i in found], ["~/code/ok/target"])
        self.assertIn(("code", "ok"), opened)
        self.assertEqual([p for p in opened if p[:1] in {("Library",), ("Desktop",), (".Trash",)}], [])

    def test_git_reads_folder_names_literally(self):
        repo = self.repo("code/r", ignore="target/\n")
        for name in ("a[1]", "a1", "c[1]"):
            self.project(f"code/r/{name}", "Cargo.toml", {"target": ("x",)})
        self.git(repo, "--literal-pathspecs", "add", "-f", "a1/target/x", "c[1]/target/x")
        self.git(repo, "commit", "-q", "-m", "two")
        self.assertEqual(
            self.reasons("build-outputs"),
            {
                "~/code/r/a[1]/target": "remove",
                "~/code/r/a1/target": "Tracked by git",
                "~/code/r/c[1]/target": "Tracked by git",
            },
        )

    def test_an_output_git_keeps_counts_as_project_content(self):
        repo = self.repo("code/app")
        self.project("code/app", "build.gradle", {".gradle": ("a",), "build": ("notes.md",)})
        self.git(repo, "add", "build.gradle", "build/notes.md", "src/main.txt")
        self.git(repo, "commit", "-q", "-m", "one")
        self.recent(self.make("code/app/build/notes.md", b"edited today"))
        report = cleanup.preview("build-outputs")
        self.assertEqual((report["folders"], report["recent"]), ([], 1))
        self.assertEqual(
            report["not_included_skipped"], [{"path": "~/code/app/build", "reason": "Tracked by git"}]
        )

    def test_a_project_inside_another_without_git_counts_as_part_of_it(self):
        self.make("code/app/package.json", b"{}")
        today = self.make("code/app/src/today.js")
        self.recent(today)
        self.project("code/app/native", "Cargo.toml", {"target": ("x",)})
        report = cleanup.preview("build-outputs")
        self.assertEqual((report["folders"], report["recent"]), ([], 1))
        old = self.now - 200 * DAY
        os.utime(today, (old, old))
        report = cleanup.preview("build-outputs")
        self.assertEqual(
            [(f["path"], f["project"]) for f in report["folders"]],
            [("~/code/app/native/target", "~/code/app/native")],
        )

    def test_a_preview_shows_every_folder_a_run_would_remove(self):
        # The other tier's folder comes first and is big; it must not use up
        # the walk this rule's folders get.
        self.make("code/py/pyproject.toml", b"")
        self.make("code/py/.venv/pyvenv.cfg")
        for i in range(80):
            self.make(f"code/py/.venv/lib/f{i}")
        self.node("code/py/.venv", 900 * MiB)
        self.project("code/rs", "Cargo.toml", {"target": ("a",)})
        with patch.object(folders.Budget.__init__, "__defaults__", (60,)):
            report = cleanup.preview("build-outputs")
            planned = folders.plan(cleanup.get_rule("build-outputs"), self.now, set())
        self.assertEqual([f["path"] for f in report["folders"]], ["~/code/rs/target"])
        self.assertEqual([folders.display(f["parts"]) for f in planned["folders"]], ["~/code/rs/target"])
        # The other tier ran out of its own walk; that is reported apart.
        self.assertEqual((report["limited"], report["not_included_limited"]), (False, True))
        self.assertEqual(report["not_included"], [])

    def test_recorded_outputs_are_filtered_before_the_row_limit(self):
        # Rows that once filled the limit: Xcode's Build, folders inside a
        # cmake-build-* folder, node_modules and hidden folders.
        for rel in (
            "Library/Developer/Xcode/DerivedData/A/Build",
            "code/c/cmake-build-debug/CMakeFiles",
            "code/n/node_modules/p/dist",
            ".cache/x/target",
            "code/x/Build",
        ):
            self.node(rel, 900 * MiB)
        self.project("code/rust", "Cargo.toml", {"target": ("a",)})
        with patch.object(folders, "NODE_ROWS", 2):
            self.assertEqual(builds.recorded(), ([(("code", "rust", "target"), 64 * MiB)], False))
            self.assertFalse(cleanup.preview("build-outputs")["limited"])
            for name in ("more", "most"):
                self.project(f"code/{name}", "Cargo.toml", {"target": ("a",)})
            rows, cut = builds.recorded()
            self.assertEqual((len(rows), cut), (2, True))
            self.assertTrue(cleanup.preview("build-outputs")["limited"])

    # ---------- second review ----------

    def test_git_is_asked_once_per_repository_not_once_per_output(self):
        import explain

        repo = self.repo("code/mono", ignore=".turbo/\ndist/\n")
        for i in range(12):
            self.project(f"code/mono/p{i}", "package.json", {".turbo": ("x",), "dist": ("a.js",)})
        # Different verdicts in one repository, and a decomposed name git
        # keeps as it is (core.precomposeunicode off) while Diskline compares
        # names in one Unicode form.
        (self.home / "code/mono/p1/.gitignore").write_text("!dist/\n")
        cafe = unicodedata.normalize("NFD", "café")
        self.project(f"code/mono/{cafe}", "package.json", {"dist": ("a.js",)})
        self.git(repo, "config", "core.precomposeunicode", "false")
        self.git(repo, "add", "-f", "p2/dist/a.js", f"{cafe}/dist/a.js")
        self.git(repo, "commit", "-q", "-m", "two")
        self.days("build-outputs-review", 30)
        calls, real = [], explain.run

        def spy(argv, *args, **kwargs):
            calls.append(argv)
            return real(argv, *args, **kwargs)

        with patch.object(explain, "run", spy):
            reasons = self.reasons("build-outputs")
        expected = {f"~/code/mono/p{i}/.turbo": "remove" for i in range(12)}
        expected |= {f"~/code/mono/p{i}/dist": "shown" for i in range(12)}
        expected |= {
            "~/code/mono/p1/dist": "Not ignored by git",
            "~/code/mono/p2/dist": "Tracked by git",
            f"~/code/mono/{cafe}/dist": "Tracked by git",
        }
        self.assertEqual(reasons, expected)
        # Where git keeps it, which files it tracks, which it neither tracks
        # nor ignores: three calls for 25 outputs.
        self.assertEqual(len([c for c in calls if c[0] == explain.GIT]), 3)
        # The same verdicts as asking for each output, also in small batches
        # and when git lists a path that matches no output.
        group = [i for i in builds.candidates({}) if not i["kept"]]
        one_by_one = [folders.git_kept(i) for i in group]
        self.assertEqual(folders.git_kept_all(("code", "mono"), group), one_by_one)
        with patch.object(folders, "GIT_PATHS", 40):
            self.assertEqual(folders.git_kept_all(("code", "mono"), group), one_by_one)
        with patch.object(folders, "git_listed", return_value=["elsewhere/x"]):
            self.assertEqual(folders.git_kept_all(("code", "mono"), group), one_by_one)

    def test_outputs_of_a_repository_inside_another_are_their_own(self):
        self.repo("code/outer", ignore=".next/\n")
        self.project("code/outer", "package.json", {".next": ("x",)})
        self.repo("code/outer/inner", ignore="target/\n")
        self.project("code/outer/inner", "Cargo.toml", {"target": ("x",)})
        self.recent(self.make("code/outer/inner/target/debug/new.o"))
        self.assertEqual(self.reasons("build-outputs"), {"~/code/outer/.next": "remove"})
        self.assertEqual(cleanup.preview("build-outputs")["recent"], 1)

    def test_a_stray_project_file_in_a_folder_in_home_joins_no_projects(self):
        self.make("Developer/package.json", b"{}")
        for name in ("a", "b"):
            self.project(f"Developer/{name}", "Cargo.toml", {"target": ("x",)})
        self.recent(self.make("Developer/other3/notes.txt"))
        self.assertEqual(
            self.reasons("build-outputs"),
            {"~/Developer/a/target": "remove", "~/Developer/b/target": "remove"},
        )
        # Further down, the nearest folder above with a project file is the
        # project, not the outermost one.
        self.make("w/x/package.json", b"{}")
        self.make("w/x/app/package.json", b"{}")
        self.project("w/x/app/native", "Cargo.toml", {"target": ("x",)})
        self.recent(self.make("w/x/other/notes.txt"))
        self.assertEqual(self.reasons("build-outputs")["~/w/x/app/native/target"], "remove")
        self.recent(self.make("w/x/app/src/today.js"))
        report = cleanup.preview("build-outputs")
        self.assertNotIn("~/w/x/app/native/target", [f["path"] for f in report["folders"]])

    def test_node_modules_keep_their_own_project(self):
        # The Stale node_modules rule's project is still the folder with
        # package.json (or the repository): a change next to it elsewhere in
        # an enclosing project does not keep it.
        self.make("code/group/package.json", b"{}")
        self.recent(self.make("code/group/other/today.txt"))
        self.make("code/group/app/package.json", b"{}")
        self.make("code/group/app/node_modules/dep/index.js")
        self.node("code/group/app/node_modules")
        self.make("code/group/app/.turbo/x")
        self.node("code/group/app/.turbo")
        report = cleanup.preview("stale-node-modules")
        self.assertEqual([f["path"] for f in report["folders"]], ["~/code/group/app/node_modules"])
        report = cleanup.preview("build-outputs")
        self.assertEqual((report["folders"], report["recent"]), ([], 1))

    def test_evidence_is_what_the_tool_writes_not_a_name(self):
        # Outside a repository: a file where the tool makes a folder, an
        # empty folder, a folder with only .DS_Store, a folder where it
        # writes a file, or what any tool leaves (a .o, CACHEDIR.TAG).
        self.make("a/App.csproj", b"")
        self.make("a/bin/Debug", b"")
        self.make("b/package.json", b"{}")
        self.make("b/out/_next", b"")
        self.make("c/main.tf", b"")
        self.make("c/.terraform/modules", b"")
        self.make("c/.terraform/terraform.tfstate/x")
        self.make("d/build.gradle", b"")
        (self.home / "d/build/kotlin").mkdir(parents=True)
        self.make("d/build/classes/.DS_Store")
        self.make("e/build.gradle", b"")
        self.make("e/build/CACHEDIR.TAG")
        self.make("e/build/x.o")
        # A type claiming it with nothing to look for keeps it: Dart's build
        # next to Gradle's classes.
        self.make("g/pubspec.yaml", b"")
        self.make("g/build.gradle", b"")
        self.make("g/build/classes/java/main/A.class")
        self.make("g/build/flutter_assets/x")
        # terraform writes .terraform/terraform.tfstate for a backend.
        self.make("f/main.tf", b"")
        self.make("f/.terraform/terraform.tfstate", b"{}")
        notes = ("a/bin", "b/out", "c/.terraform", "d/build", "e/build", "g/build")
        for rel in notes:
            self.make(f"{rel}/my-script.sh")
            self.make(f"{rel}/secret-notes.txt")
        for rel in (*notes, "f/.terraform"):
            self.node(rel)
        self.days("build-outputs-review", 30)
        expected = {f"~/{rel}": "No build files inside" for rel in notes}
        expected |= {"~/g/build": "Not in a git repository", "~/f/.terraform": "remove"}
        self.assertEqual(self.reasons("build-outputs-review"), expected)
        self.enable("build-outputs-review")
        cleanup.run_due(self.now)
        for rel in notes:
            self.assertTrue((self.home / rel / "secret-notes.txt").exists(), rel)
        self.assertFalse((self.home / "f/.terraform").exists())


if __name__ == "__main__":
    unittest.main()
