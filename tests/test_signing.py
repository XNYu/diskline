"""Local code signing, the prebuilt scanner and the launcher's uv check.

Certificate work happens only in a keychain file inside a temporary folder:
it is never added to the keychain search list, the login keychain and trust
settings are never touched, and only an identity whose key trusts codesign
signs anything, so no password prompt appears."""

import contextlib
import json
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import install
import space
import storage

ROOT = Path(__file__).resolve().parent.parent
TOOLS = sys.platform == "darwin" and all(
    Path(p).exists() for p in (install.SECURITY, install.CODESIGN, install.OPENSSL)
)


def search_list():
    return subprocess.run(
        [install.SECURITY, "list-keychains", "-d", "user"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def restore_search_list(listing):
    paths = [line.strip().strip('"') for line in listing.splitlines() if line.strip()]
    subprocess.run(
        [install.SECURITY, "list-keychains", "-d", "user", "-s", *paths], check=True
    )


def key_blocks(keychain):
    """Private-key records of a keychain dump (attributes and access list)."""
    dump = subprocess.run(
        [install.SECURITY, "dump-keychain", "-a", str(keychain)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    blocks = dump.split('keychain: "')[1:]
    return [b for b in blocks if "\nclass: 0x00000010" in b]


def sign_entry(block):
    """The access-list entry that authorizes signing, as text."""
    entries = block.split("    entry ")[1:]
    return next(
        e for e in entries if "authorizations" in e and " sign" in e.split("\n")[1]
    )


def runtime_flags(path, arch=None):
    """The CodeDirectory flags codesign -dv prints, such as "adhoc,runtime"."""
    result = subprocess.run(
        [install.CODESIGN, "-dv", *(["--arch", arch] if arch else []), str(path)],
        capture_output=True,
        text=True,
        check=True,
    )
    line = next(
        line for line in result.stderr.splitlines() if line.startswith("CodeDirectory")
    )
    return line.split("flags=")[1].split("(")[1].split(")")[0].split(",")


@unittest.skipUnless(TOOLS, "needs macOS security, codesign and openssl")
class SigningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.listing = search_list()

        def unchanged():
            assert search_list() == cls.listing, "keychain search list changed"

        cls.addClassCleanup(unchanged)
        cls.stack = contextlib.ExitStack()
        cls.addClassCleanup(cls.stack.close)
        cls.stack.enter_context(
            patch.object(
                install,
                "login_keychain",
                side_effect=AssertionError("tests must not use the login keychain"),
            )
        )
        cls.tmp = Path(cls.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        cls.keychain = str(cls.tmp / "test.keychain-db")
        password = secrets.token_hex(16)
        subprocess.run(
            [install.SECURITY, "create-keychain", "-p", password, cls.keychain],
            check=True,
            capture_output=True,
        )
        # Older macOS versions add a created keychain to the search list.
        if search_list() != cls.listing:
            restore_search_list(cls.listing)
        cls.stack.callback(
            subprocess.run,
            [install.SECURITY, "delete-keychain", cls.keychain],
            capture_output=True,
        )
        subprocess.run(
            [install.SECURITY, "unlock-keychain", "-p", password, cls.keychain],
            check=True,
        )
        subprocess.run(
            [install.SECURITY, "set-keychain-settings", cls.keychain], check=True
        )
        cls.messages = []
        # The real thing: an identity whose key no application may use without
        # the password. Nothing in these tests signs with it.
        cls.guarded = install.ensure_identity(cls.keychain, cls.messages.append)
        # A test identity whose key trusts codesign, so signing needs no prompt.
        cls.identity = install.create_identity(
            cls.keychain, name="Diskline Test Signing", allow=(install.CODESIGN,)
        )

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(dir=self.tmp))
        self.addCleanup(shutil.rmtree, self.work, True)
        self.addCleanup(lambda: self.assertEqual(search_list(), self.listing))

    def binary(self, name="Diskline"):
        path = self.work / name
        shutil.copyfile(install.PREBUILT, path)
        path.chmod(0o755)
        return path

    def test_created_identity_key_is_non_extractable_and_trusts_no_application(self):
        self.assertTrue(self.guarded)
        self.assertTrue(any("Creating" in m for m in self.messages))
        # Found again, not created twice.
        self.assertEqual(install.ensure_identity(self.keychain, print), self.guarded)
        listing = subprocess.run(
            [install.SECURITY, "find-identity", "-p", "codesigning", self.keychain],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        self.assertEqual(listing.count(f'"{install.IDENTITY}"'), 1)
        # Untrusted (no trust setting was added), yet usable by codesign.
        self.assertIn("CSSMERR_TP_NOT_TRUSTED", listing)
        block = next(
            b
            for b in key_blocks(self.keychain)
            if f"description: {install.IDENTITY}" in b
        )
        self.assertIn("0x00000010 <uint32>=0x00000000", block)  # extractable: no
        self.assertIn("0x00000011 <uint32>=0x00000001", block)  # never extractable
        entry = sign_entry(block)
        self.assertIn("applications (0):", entry)
        self.assertNotIn("/usr/bin/security", block)
        self.assertNotIn("/usr/bin/codesign", block)
        pem = subprocess.run(
            [
                install.SECURITY,
                "find-certificate",
                "-c",
                install.IDENTITY,
                "-p",
                self.keychain,
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        text = subprocess.run(
            [install.OPENSSL, "x509", "-noout", "-text", "-enddate"],
            input=pem,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        self.assertIn(f"CN={install.IDENTITY}", text.replace(" = ", "="))
        self.assertIn("Code Signing", text)
        self.assertIn("Digital Signature", text)
        self.assertIn("CA:FALSE", text)
        end = text.split("notAfter=")[1].strip()
        years = int(end.split()[3]) - time.gmtime().tm_year
        self.assertIn(years, (9, 10))

    def test_sign_pins_identifier_and_certificate(self):
        first = self.binary()
        second = self.work / "other"  # stands in for a different build
        shutil.copyfile("/usr/bin/true", second)
        said = []
        for path in (first, second):
            signer = install.sign(
                path, keychain=self.keychain, identity=self.identity, echo=said.append
            )
            self.assertEqual(signer, self.identity)
        requirement = (
            f'identifier Diskline and certificate leaf = H"{self.identity.lower()}"'
        )
        # The same requirement for both builds: a rebuild keeps the grant.
        self.assertEqual(install.designated_requirement(first), requirement)
        self.assertEqual(install.designated_requirement(second), requirement)
        self.assertEqual(install.signer_of(first), self.identity)
        subprocess.run([install.CODESIGN, "--verify", "--strict", first], check=True)
        # Hardened runtime on both slices of the universal scanner.
        for arch in ("arm64", "x86_64"):
            self.assertIn("runtime", runtime_flags(first, arch))
            self.assertTrue(install.hardened(first, arch))
        self.assertTrue(any("Do not click Always Allow" in m for m in said))
        self.assertTrue(any("while ./diskline install runs" in m for m in said))
        # This test key trusts codesign, so nothing asked: that is reported.
        self.assertTrue(any("without asking for your password" in m for m in said))

    def test_failed_or_cancelled_signing_falls_back_to_ad_hoc(self):
        said = []
        path = self.binary()
        # codesign fails for real: no such identity in the keychain.
        signer = install.sign(
            path, keychain=self.keychain, identity="0" * 40, echo=said.append
        )
        self.assertEqual(signer, "adhoc")
        self.assertTrue(install.designated_requirement(path).startswith("cdhash "))
        self.assertIn("runtime", runtime_flags(path))
        self.assertTrue(install.hardened(path))
        self.assertTrue(any("granted again after every rebuild" in m for m in said))
        # A cancelled password prompt makes codesign fail the same way.
        with patch.object(
            install, "sign_with", return_value="User canceled the operation"
        ):
            said.clear()
            signer = install.sign(
                path, keychain=self.keychain, identity=self.identity, echo=said.append
            )
        self.assertEqual(signer, "adhoc")
        self.assertTrue(any("User canceled" in m for m in said))
        # No identity at all.
        self.assertEqual(
            install.sign(path, keychain=self.keychain, identity=None, echo=said.append),
            "adhoc",
        )

    def test_weaker_designated_requirement_is_rejected(self):
        path = self.binary()
        with patch.object(
            install, "designated_requirement", return_value="identifier Diskline"
        ):
            reason = install.sign_with(
                path, "Diskline", self.keychain, self.identity, lambda m: None
            )
        self.assertIn("not this certificate", reason)
        self.assertIsNone(install.signer_of(path, requirement="identifier Diskline"))
        self.assertEqual(install.signer_of(path, requirement='cdhash H"00"'), "adhoc")

    def test_key_reaches_disk_only_encrypted_and_is_removed(self):
        scratch = self.work / "tmp"
        scratch.mkdir()
        run = subprocess.run
        seen = []

        def spy(args, *rest, **kwargs):
            args = [str(a) for a in args]
            if args[:2] == [install.SECURITY, "import"] and "priv" in args:
                key = Path(args[2])
                seen.append(key.name)
                self.assertEqual(stat.S_IMODE(key.parent.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)
                data = key.read_bytes()
                self.assertNotIn(b"PRIVATE KEY", data)
                plain = run(
                    [
                        install.OPENSSL,
                        "pkcs8",
                        "-inform",
                        "DER",
                        "-nocrypt",
                        "-in",
                        key,
                    ],
                    capture_output=True,
                    check=False,
                )
                self.assertNotEqual(plain.returncode, 0)  # encrypted
                if spy.fail:
                    return subprocess.CompletedProcess(args, 1, b"", b"import refused")
            return run(args, *rest, **kwargs)

        spy.fail = False
        with (
            patch.object(tempfile, "tempdir", str(scratch)),
            patch.object(subprocess, "run", spy),
        ):
            created = install.create_identity(
                self.keychain, name="Diskline Test Encrypted", allow=(install.CODESIGN,)
            )
            self.assertEqual(list(scratch.iterdir()), [])
            spy.fail = True
            with self.assertRaises(install.SigningError):
                install.create_identity(self.keychain, name="Diskline Test Failed")
        # The file name is what the password prompt calls the key.
        self.assertEqual(
            seen, ["Diskline Test Encrypted.p8", "Diskline Test Failed.p8"]
        )
        self.assertEqual(list(scratch.iterdir()), [])
        self.assertTrue(created)
        # The failed attempt leaves no certificate without its key behind.
        orphan = subprocess.run(
            [
                install.SECURITY,
                "find-certificate",
                "-c",
                "Diskline Test Failed",
                self.keychain,
            ],
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(orphan.returncode, 0)

    def test_build_probe_signs_once_and_rebuilds_instead_of_signing_again(self):
        project = self.work / "project"
        (project / "native/prebuilt").mkdir(parents=True)
        shutil.copyfile(install.SOURCE, project / "native/probe.c")
        shutil.copyfile(install.PREBUILT, project / "native/prebuilt/Diskline")
        shutil.copyfile(
            install.PREBUILT_RECORD, project / "native/prebuilt/Diskline.json"
        )
        prebuilt = install.sha256(install.PREBUILT.read_bytes())
        scanner = project / "native/Diskline"
        said = []
        signed = []  # sha256 of each file handed to sign, as it was then
        real_sign = install.sign

        def sign(path, *args, **kwargs):
            signed.append(install.sha256(Path(path).read_bytes()))
            return real_sign(path, *args, **kwargs)

        with (
            patch.object(install, "sign", sign),
            patch.object(install, "PROJECT", project),
            patch.object(install, "SOURCE", project / "native/probe.c"),
            patch.object(install, "SCANNER", scanner),
            patch.object(install, "SCANNER_STAMP", project / "native/.scanner.sha256"),
            patch.object(install, "PREBUILT", project / "native/prebuilt/Diskline"),
            patch.object(
                install, "PREBUILT_RECORD", project / "native/prebuilt/Diskline.json"
            ),
            patch.object(install, "developer_tools", return_value=False),
            patch.object(
                install,
                "ensure_identity",
                lambda keychain, echo, prefer=None: self.identity,
            ),
        ):

            def build():
                return install.build_probe(self.keychain, said.append)

            self.assertTrue(build())
            self.assertEqual(install.signer_of(scanner), self.identity)
            self.assertTrue(install.hardened(scanner))
            stamp = json.loads(install.SCANNER_STAMP.read_text())
            self.assertEqual(
                (stamp["origin"], stamp["signer"]), ("prebuilt", self.identity)
            )
            self.assertEqual(signed, [prebuilt])
            inode = scanner.stat().st_ino
            self.assertFalse(build())  # unchanged: not signed again
            self.assertEqual(scanner.stat().st_ino, inode)
            self.assertEqual(len(signed), 1)

            # Another binary put in its place while the stamp still matches
            # (/usr/bin/true stands for anything) is never signed: the
            # scanner is produced again and that build is signed.
            swapped = scanner.with_name("swapped")
            shutil.copyfile("/usr/bin/true", swapped)
            real_sign(swapped, keychain=self.keychain, identity=None, echo=said.append)
            stranger = install.sha256(swapped.read_bytes())
            swapped.rename(scanner)
            signed.clear()
            said.clear()
            self.assertTrue(build())
            self.assertEqual(signed, [prebuilt])
            self.assertNotIn(stranger, signed)
            self.assertEqual(install.signer_of(scanner), self.identity)
            # It is the scanner again (no arguments: exit status 2), not true.
            self.assertEqual(subprocess.run([scanner], check=False).returncode, 2)

            # An ad-hoc build from before (or after a cancelled prompt) is
            # replaced by a new build signed with the identity, and the
            # changed signature is announced.
            adhoc = scanner.with_name("adhoc")
            shutil.copyfile(install.PREBUILT, adhoc)
            real_sign(adhoc, keychain=self.keychain, identity=None, echo=said.append)
            adhoc.rename(scanner)
            signed.clear()
            said.clear()
            self.assertTrue(build())
            self.assertEqual(signed, [prebuilt])
            self.assertEqual(install.signer_of(scanner), self.identity)
            self.assertTrue(
                any("Full Disk Access granted to the earlier" in m for m in said)
            )

            # A build signed with the identity before the hardened runtime is
            # built and signed again; its designated requirement stays, so the
            # grant does too.
            old = scanner.with_name("old")
            shutil.copyfile(install.PREBUILT, old)
            subprocess.run(
                [
                    install.CODESIGN,
                    "--force",
                    "--sign",
                    self.identity,
                    "--keychain",
                    self.keychain,
                    "--identifier",
                    install.IDENTIFIER,
                    "--timestamp=none",
                    "-r=designated => identifier "
                    f'"{install.IDENTIFIER}" and certificate leaf = '
                    f'H"{self.identity.lower()}"',
                    old,
                ],
                check=True,
                capture_output=True,
            )
            self.assertFalse(install.hardened(old))
            requirement = install.designated_requirement(old)
            old.rename(scanner)
            signed.clear()
            said.clear()
            self.assertTrue(build())
            self.assertEqual(signed, [prebuilt])
            self.assertTrue(install.hardened(scanner))
            self.assertEqual(install.designated_requirement(scanner), requirement)
            self.assertFalse(any("no longer applies" in m for m in said))
            self.assertFalse(build())

            # A source change the prebuilt does not match needs the compiler.
            install.SOURCE.write_text(install.SOURCE.read_text() + "\n// changed\n")
            with self.assertRaises(SystemExit) as raised:
                build()
            self.assertIn("xcode-select --install", str(raised.exception))
            self.assertIn("another version of native/probe.c", str(raised.exception))


INJECTED = r"""
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
__attribute__((constructor)) static void loaded(void) {
    int fd = open(MARKER, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) return;
    dprintf(fd, "%s\n", getenv("DISKLINE_OWN") ? "child" : "parent");
    close(fd);
}
"""


@unittest.skipUnless(TOOLS, "needs macOS codesign")
class InjectionTests(unittest.TestCase):
    """DYLD_INSERT_LIBRARIES must not load code into the scanner, above all
    into the respawned child that holds Full Disk Access. The library is
    built in a temporary folder and only records which process loaded it."""

    def setUp(self):
        if not install.developer_tools():
            self.skipTest("needs clang (the Xcode Command Line Tools)")
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.marker = self.tmp / "loaded"
        self.library = self.tmp / "inject.dylib"
        source = self.tmp / "inject.c"
        source.write_text(INJECTED)
        subprocess.run(
            [
                "/usr/bin/clang",
                "-arch",
                "arm64",
                "-arch",
                "x86_64",
                "-dynamiclib",
                f'-DMARKER="{self.marker}"',
                source,
                "-o",
                self.library,
            ],
            check=True,
            capture_output=True,
        )
        self.readable = self.tmp / "readable"
        self.readable.mkdir()

    def scanner(self, name, hardened):
        path = self.tmp / name / "Diskline"
        path.parent.mkdir()
        shutil.copyfile(install.PREBUILT, path)
        path.chmod(0o755)
        if hardened:  # as install signs it, ad-hoc when there is no identity
            install.sign(
                path, keychain=self.tmp / "unused", identity=None, echo=lambda m: None
            )
        else:  # the signature install used to make
            subprocess.run(
                [install.CODESIGN, "--force", "-s", "-", "--identifier", "Diskline"]
                + [path],
                check=True,
                capture_output=True,
            )
        return path

    def run_injected(self, scanner):
        self.marker.unlink(missing_ok=True)
        result = subprocess.run(
            [scanner, "access", "--own", self.readable],
            env={
                "PATH": "/usr/bin:/bin",
                "DYLD_INSERT_LIBRARIES": str(self.library),
            },
            capture_output=True,
            timeout=30,
            check=False,
        )
        loaded = self.marker.read_text().split() if self.marker.exists() else []
        return result.returncode, loaded

    def test_injected_library_is_ignored(self):
        plain = self.scanner("plain", hardened=False)
        code, loaded = self.run_injected(plain)
        if "parent" not in loaded:
            self.skipTest("this macOS ignores DYLD_INSERT_LIBRARIES altogether")
        # Without the hardened runtime the first process loads it, but the
        # respawned child gets a fixed environment and does not.
        self.assertEqual((code, loaded), (0, ["parent"]))
        hardened = self.scanner("hardened", hardened=True)
        self.assertIn("runtime", runtime_flags(hardened))
        # With it, neither process loads it, and the scanner still works.
        self.assertEqual(self.run_injected(hardened), (0, []))


class DuplicateIdentityTests(unittest.TestCase):
    def listing(self, *names):
        lines = ["Policy: Code Signing", "  Matching identities"]
        for i, (sha1, name) in enumerate(names, 1):
            lines.append(f'  {i}) {sha1} "{name}" (CSSMERR_TP_NOT_TRUSTED)')
        lines.append(f"     {len(names)} identities found")
        return subprocess.CompletedProcess([], 0, "\n".join(lines) + "\n", "")

    def test_more_than_one_identity_is_reported(self):
        first, second, other = "A" * 40, "B" * 40, "C" * 40
        said = []
        found = self.listing(
            (first, install.IDENTITY),
            (other, "Someone Else"),
            (second, install.IDENTITY),
        )
        with patch.object(subprocess, "run", return_value=found):
            self.assertEqual(
                install.find_identity("test.keychain", echo=said.append), first
            )
            self.assertEqual(len(said), 1)
            self.assertIn(f"2 \"{install.IDENTITY}\" identities", said[0])
            self.assertIn(f"{first}, {second}", said[0])
            self.assertIn(f"Using {first}.", said[0])
            self.assertIn("security delete-identity -Z", said[0])
            self.assertNotIn(other, said[0])
            said.clear()
            # The identity the current scanner is signed with is kept.
            self.assertEqual(
                install.ensure_identity("test.keychain", said.append, prefer=second),
                second,
            )
            self.assertIn(f"Using {second} (the current scanner", said[0])
        with patch.object(
            subprocess, "run", return_value=self.listing((first, install.IDENTITY))
        ):
            said.clear()
            self.assertEqual(
                install.find_identity("test.keychain", echo=said.append), first
            )
            self.assertEqual(said, [])


class PrebuiltTests(unittest.TestCase):
    def setUp(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.native = tmp / "native"
        (self.native / "prebuilt").mkdir(parents=True)
        self.source = self.native / "probe.c"
        self.prebuilt = self.native / "prebuilt/Diskline"
        self.record = self.native / "prebuilt/Diskline.json"
        shutil.copyfile(install.SOURCE, self.source)
        shutil.copyfile(install.PREBUILT, self.prebuilt)
        shutil.copyfile(install.PREBUILT_RECORD, self.record)
        for name, value in (
            ("SOURCE", self.source),
            ("PREBUILT", self.prebuilt),
            ("PREBUILT_RECORD", self.record),
        ):
            self.enterContext(patch.object(install, name, value))
        self.output = tmp / "Diskline"

    def test_committed_prebuilt_matches_the_source(self):
        """Fails after native/probe.c changes until ./diskline build-scanner
        regenerates native/prebuilt."""
        with (
            patch.object(install, "SOURCE", ROOT / "native/probe.c"),
            patch.object(install, "PREBUILT", ROOT / "native/prebuilt/Diskline"),
            patch.object(
                install, "PREBUILT_RECORD", ROOT / "native/prebuilt/Diskline.json"
            ),
        ):
            self.assertIsNone(install.prebuilt_problem())
        record = json.loads(self.record.read_text())
        self.assertEqual(record["archs"], ["arm64", "x86_64"])
        self.assertEqual(record["flags"], install.CFLAGS + install.LDFLAGS)

    def test_prebuilt_is_used_only_for_its_exact_source(self):
        self.assertIsNone(install.prebuilt_problem())
        with patch.object(install, "developer_tools", return_value=False):
            self.assertEqual(install.produce(self.output, print), "prebuilt")
        self.assertEqual(self.output.read_bytes(), self.prebuilt.read_bytes())
        original = self.source.read_bytes()
        self.source.write_bytes(original + b"\n")
        self.assertIn("another version", install.prebuilt_problem())
        with (
            patch.object(install, "developer_tools", return_value=False),
            self.assertRaises(SystemExit),
        ):
            install.produce(self.output, print)
        self.source.write_bytes(original)
        record = json.loads(self.record.read_text())
        self.record.write_text(json.dumps(record | {"flags": ["-O0"]}))
        self.assertIn("other compiler flags", install.prebuilt_problem())
        self.record.write_text(json.dumps(record))
        self.prebuilt.write_bytes(self.prebuilt.read_bytes() + b"\0")
        self.assertIn("does not match its record", install.prebuilt_problem())
        self.prebuilt.unlink()
        self.assertIn("no prebuilt", install.prebuilt_problem())

    def test_prebuilt_bytes_are_read_once(self):
        """The bytes checked against the record are the bytes installed, even
        if the file changes after the check."""
        expected = self.prebuilt.read_bytes()
        real = install.verified_prebuilt

        def checked_then_swapped():
            result = real()
            self.prebuilt.write_bytes(b"swapped after the check")
            return result

        with (
            patch.object(install, "developer_tools", return_value=False),
            patch.object(install, "verified_prebuilt", checked_then_swapped),
        ):
            self.assertEqual(install.produce(self.output, print), "prebuilt")
        self.assertEqual(self.output.read_bytes(), expected)

    def matching_toolchain(self):
        if not install.developer_tools():
            self.skipTest("needs the Xcode Command Line Tools")
        recorded = json.loads(self.record.read_text()).get("toolchain")
        if install.toolchain() != recorded:
            self.skipTest(f"built with {recorded}, this Mac has {install.toolchain()}")

    def test_committed_prebuilt_rebuilds_byte_for_byte(self):
        """With the recorded clang and SDK, build-scanner --check rebuilds
        native/probe.c and gets the committed binary exactly."""
        self.matching_toolchain()
        said = []
        with (
            patch.object(install, "SOURCE", ROOT / "native/probe.c"),
            patch.object(install, "PREBUILT", ROOT / "native/prebuilt/Diskline"),
            patch.object(
                install, "PREBUILT_RECORD", ROOT / "native/prebuilt/Diskline.json"
            ),
        ):
            self.assertEqual(install.build_scanner(check=True, echo=said.append), 0)
        self.assertIn("is a build of native/probe.c", said[-1])

    def test_record_is_no_proof_but_check_finds_a_changed_binary(self):
        """Whoever changes the binary can change its record: install then
        accepts it, which is why it is not a signature. --check rebuilds the
        source and finds the difference."""
        self.matching_toolchain()
        data = bytearray(self.prebuilt.read_bytes())
        data[-1] ^= 0xFF
        self.prebuilt.write_bytes(bytes(data))
        record = json.loads(self.record.read_text())
        record["binary_sha256"] = install.sha256(bytes(data))
        self.record.write_text(json.dumps(record))
        self.assertIsNone(install.prebuilt_problem())
        said = []
        self.assertEqual(install.build_scanner(check=True, echo=said.append), 1)
        self.assertTrue(any("differs from this build" in m for m in said))

    def test_source_build_is_preferred_when_clang_is_installed(self):
        built = []

        def compile_scanner(output):
            built.append(output)
            Path(output).write_bytes(b"from source")

        with (
            patch.object(install, "developer_tools", return_value=True),
            patch.object(install, "compile_scanner", compile_scanner),
        ):
            self.assertEqual(install.produce(self.output, print), "source")
        self.assertEqual(self.output.read_bytes(), b"from source")
        said = []

        def broken(output):
            raise subprocess.CalledProcessError(1, "clang")

        with (
            patch.object(install, "developer_tools", return_value=True),
            patch.object(install, "compile_scanner", broken),
        ):
            self.assertEqual(install.produce(self.output, said.append), "prebuilt")
            self.assertTrue(any("using the prebuilt copy" in m for m in said))
            self.source.write_bytes(self.source.read_bytes() + b"\n")
            with self.assertRaises(subprocess.CalledProcessError):
                install.produce(self.output, said.append)

    def test_missing_developer_tools_are_detected_without_running_clang(self):
        missing = subprocess.CompletedProcess(
            [], 2, "", "unable to get active developer directory"
        )
        with patch.object(subprocess, "run", return_value=missing) as run:
            self.assertFalse(install.developer_tools())
        self.assertEqual(run.call_args[0][0], ["/usr/bin/xcode-select", "-p"])


@unittest.skipUnless(sys.platform == "darwin", "Full Disk Access is macOS-only")
class AccessStateTests(unittest.TestCase):
    def setUp(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (tmp / "home").mkdir()
        self.enterContext(patch.object(storage, "HOME", tmp / "home"))
        self.enterContext(patch.object(storage, "STATE", tmp / "state"))
        self.enterContext(patch.object(space, "DATA", str(tmp)))
        self.enterContext(patch.object(space, "open_fda_settings", lambda: None))
        storage.initialize()
        self.build = "build-1"
        self.enterContext(patch.object(space, "probe_build", lambda: self.build))
        self.tracker = space.Space()

    def check(self, granted):
        self.tracker.fda_checked = 0
        with patch.object(space, "full_disk_access", return_value=granted):
            self.tracker.check_access(time.time())
        state = space.scan_state()
        return state["fda"], state["fda_regrant"]

    def test_a_new_signature_waits_for_a_regrant(self):
        self.assertEqual(self.check(False), ("off", False))  # never granted
        self.assertEqual(self.check(True), ("on", False))
        self.build = "build-2"  # the scanner was signed anew
        self.assertEqual(self.check(False), ("off", True))
        import agent

        self.assertTrue(agent.full_disk_access()["regrant"])
        self.assertEqual(self.check(True), ("on", False))
        # Switched off by the owner for the same build: plain off.
        self.assertEqual(self.check(False), ("off", False))

    def test_grant_recorded_before_this_version_counts_as_earlier(self):
        storage.status("fda", "on")  # no build recorded with it
        self.assertEqual(self.check(False), ("off", True))


class LauncherTests(unittest.TestCase):
    def setUp(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.project = tmp / "project"
        self.project.mkdir()
        shutil.copy2(ROOT / "diskline", self.project / "diskline")
        self.bin = tmp / "bin"
        self.bin.mkdir()
        self.log = tmp / "log"
        # Downloads would show up here: the launcher must never fetch anything.
        for tool in ("curl", "wget"):
            self.tool(tool, f'echo {tool} "$@" >> "{self.log}"\nexit 1\n')
        self.env = {
            "PATH": f"{self.bin}:/usr/bin:/bin",
            "HOME": str(tmp / "home"),
        }

    def tool(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o755)

    def launch(self, *args):
        return subprocess.run(
            [str(self.project / "diskline"), *args],
            capture_output=True,
            text=True,
            env=self.env,
            check=False,
        )

    def test_missing_uv_prints_how_to_install_it(self):
        if any(Path(p).exists() for p in ("/opt/homebrew/bin/uv", "/usr/local/bin/uv")):
            self.skipTest("uv is installed system-wide")
        for args in (["install"], ["status"]):
            result = self.launch(*args)
            self.assertEqual(result.returncode, 1)
            # Linux has no Homebrew to suggest.
            if sys.platform == "darwin":
                self.assertIn("brew install uv", result.stderr)
            else:
                self.assertNotIn("brew", result.stderr)
            self.assertIn("https://astral.sh/uv/install.sh", result.stderr)
            self.assertIn("./diskline install", result.stderr)
        self.assertFalse(self.log.exists())

    def test_install_sets_up_the_environment_with_uv(self):
        self.tool(
            "uv",
            f'echo uv "$@" >> "{self.log}"\n'
            'mkdir -p "$3/.venv/bin"\n'
            'printf \'#!/bin/sh\\necho python "$@"\\n\' > "$3/.venv/bin/python"\n'
            'chmod +x "$3/.venv/bin/python"\n',
        )
        result = self.launch("status")
        self.assertEqual(result.returncode, 1)
        self.assertIn("not set up yet", result.stderr)
        self.assertFalse(self.log.exists())
        result = self.launch("install")
        self.assertEqual(result.returncode, 0, result.stderr)
        # On Linux the system Python can be too old: uv brings its own.
        managed = " --managed-python" if sys.platform == "linux" else ""
        self.assertEqual(
            self.log.read_text(), f"uv sync --project {self.project} --locked{managed}\n"
        )
        self.assertEqual(result.stdout, f"python {self.project / 'main.py'} install\n")


if __name__ == "__main__":
    unittest.main()
