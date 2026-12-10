import base64
import hashlib
import json
import os
import platform
import plistlib
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

import menubar
from dashboard import PORT, url
from storage import HOME, HOME_LINK, LINUX, PROJECT, SCANNER, SCANNER_STAMP, STATE

MONITOR = "local.diskline.monitor"
LEGACY_TUNNEL = "local.diskline.tunnel"
APP_SOURCES = PROJECT / "native/menubar"
APP_ICON = APP_SOURCES / "AppIcon.icns"
APP_STAMP = PROJECT / "native/.menubar.sha256"
APP_EXECUTABLE = "Contents/MacOS/Diskline"
APP_ICON_DEST = "Contents/Resources/AppIcon.icns"
LSREGISTER = (
    "/System/Library/Frameworks/CoreServices.framework/Frameworks/"
    "LaunchServices.framework/Support/lsregister"
)

SOURCE = PROJECT / "native/probe.c"
# A universal scanner built from SOURCE, for Macs without the Xcode Command
# Line Tools. Its record names the source it was built from.
PREBUILT = PROJECT / "native/prebuilt/Diskline"
PREBUILT_RECORD = PROJECT / "native/prebuilt/Diskline.json"
# Universal with a fixed deployment target: one build runs on every supported
# Mac, and the same toolchain rebuilds it byte for byte (build-scanner --check).
CFLAGS = [
    "-Wall",
    "-Wextra",
    "-O2",
    "-arch",
    "arm64",
    "-arch",
    "x86_64",
    "-mmacosx-version-min=11.0",
]
LDFLAGS = ["-framework", "CoreServices"]

# macOS identifies code under Full Disk Access by its designated requirement.
# Ad-hoc signing pins it to one build's hash; signing with this local
# certificate pins it to identifier and certificate, which rebuilds keep.
IDENTITY = "Diskline Local Code Signing"
IDENTIFIER = "Diskline"
CERT_DAYS = 3650
OPENSSL = "/usr/bin/openssl"  # LibreSSL, part of macOS
SECURITY = "/usr/bin/security"
CODESIGN = "/usr/bin/codesign"
# codesign finishing faster than a person can type a password means the key
# let it sign without asking (Always Allow was chosen at some point).
UNATTENDED_SECONDS = 1.0
CERT_CONFIG = """[req]
distinguished_name = dn
prompt = no
x509_extensions = ext
[dn]
CN = {name}
[ext]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, codeSigning
subjectKeyIdentifier = hash
"""
IDENTITY_LINE = re.compile(r'^\s*\d+\)\s+([0-9A-F]{40})\s+"(.*)"(?:\s+\((.*)\))?\s*$')
LEAF_REQUIREMENT = re.compile(
    r'^identifier "?([^" ]+)"? and certificate leaf = H"([0-9a-fA-F]{40})"$'
)
# Every signature Diskline makes uses the hardened runtime: dyld then ignores
# DYLD_INSERT_LIBRARIES and the other DYLD_* variables, so nobody can load
# code into the scanner that holds Full Disk Access.
RUNTIME = ["--options", "runtime"]
CODE_FLAGS = re.compile(r"\bflags=0x[0-9a-fA-F]+\(([^)]*)\)")


class SigningError(Exception):
    pass


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def failure(result):
    """The last line a failed command printed, for a one-line message."""
    text = result.stderr or result.stdout or b""
    if isinstance(text, bytes):
        text = text.decode(errors="replace")
    lines = text.strip().splitlines()
    return lines[-1] if lines else f"exit status {result.returncode}"


# ---- signing identity ------------------------------------------------------


def login_keychain():
    result = subprocess.run(
        [SECURITY, "login-keychain"], capture_output=True, text=True, check=False
    )
    path = result.stdout.strip().strip('"')
    if result.returncode == 0 and path:
        return path
    return str(Path.home() / "Library/Keychains/login.keychain-db")


def find_identity(keychain, name=IDENTITY, prefer=None, echo=None):
    """SHA-1 of a code-signing identity (certificate plus private key) named
    name in keychain, or None. Self-signed, it is listed as not trusted;
    codesign signs with it all the same. Expired ones are skipped.

    Diskline creates one such identity. More than one may mean another program
    planted its own under the same name, so echo is told which one is used."""
    result = subprocess.run(
        [SECURITY, "find-identity", "-p", "codesigning", str(keychain)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        return None
    found = []
    for line in result.stdout.splitlines():
        match = IDENTITY_LINE.match(line)
        problem = match and match[3] or ""
        if (
            match
            and match[2] == name
            and not any(p in problem for p in ("EXPIRED", "NOT_VALID_YET", "REVOKED"))
            and match[1] not in found
        ):
            found.append(match[1])
    if not found:
        return None
    chosen = prefer if prefer in found else found[0]
    if len(found) > 1 and echo:
        why = " (the current scanner is signed with it)" if chosen == prefer else ""
        echo(
            f'{len(found)} "{name}" identities are in {keychain}: '
            f"{', '.join(found)}. Using {chosen}{why}. Diskline creates only one; "
            "another program may have added the others so that binaries it signs "
            "pass for the scanner. Check them in Keychain Access and delete the "
            f'ones you do not recognize: security delete-identity -Z <SHA-1> "{keychain}".'
        )
    return chosen


def certificate_sha1(pem):
    body = pem.split("-----BEGIN CERTIFICATE-----")[1].split(
        "-----END CERTIFICATE-----"
    )[0]
    return hashlib.sha1(base64.b64decode("".join(body.split()))).hexdigest().upper()


def create_identity(keychain, name=IDENTITY, days=CERT_DAYS, allow=()):
    """Create a self-signed code-signing certificate and its private key in
    keychain and return the certificate's SHA-1.

    The key is generated by /usr/bin/openssl and handed between commands
    through pipes; it reaches disk only encrypted with a one-time passphrase,
    in a private temporary folder that is removed afterwards. It is imported
    non-extractable, and its access list names no application (allow lists
    applications to trust, for tests), so every signature asks for the
    keychain password: no program can sign with it unnoticed."""
    passphrase = secrets.token_hex(16)
    env = {**os.environ, "DISKLINE_KEY_PASSPHRASE": passphrase}

    def openssl(args, key, **extra):
        result = subprocess.run(
            [OPENSSL, *map(str, args)],
            input=key,
            capture_output=True,
            check=False,
            **extra,
        )
        if result.returncode:
            raise SigningError(f"openssl {args[0]}: {failure(result)}")
        return result.stdout

    mask = os.umask(0o077)
    try:
        key = openssl(["genrsa", "3072"], None)
        with tempfile.TemporaryDirectory(prefix="diskline-identity-") as tmp:
            folder = Path(tmp)  # created 0700
            config = folder / "cert.cnf"
            config.write_text(CERT_CONFIG.format(name=name))
            cert = folder / "cert.pem"
            openssl(
                [
                    "req",
                    "-new",
                    "-x509",
                    "-key",
                    "/dev/stdin",
                    "-config",
                    config,
                    "-days",
                    days,
                    "-sha256",
                    "-out",
                    cert,
                ],
                key,
            )
            # macOS imports a private key as non-extractable only from this
            # form: -x has no effect on a PKCS#12 file. The file name becomes
            # the key's name in the password prompt.
            wrapped = folder / f"{name}.p8"
            openssl(
                [
                    "pkcs8",
                    "-topk8",
                    "-v1",
                    "PBE-SHA1-3DES",
                    "-passout",
                    "env:DISKLINE_KEY_PASSPHRASE",
                    "-outform",
                    "DER",
                    "-out",
                    wrapped,
                ],
                key,
                env=env,
            )
            del key
            sha1 = certificate_sha1(cert.read_text())
            result = subprocess.run(
                [SECURITY, "import", cert, "-k", keychain, "-t", "cert", "-f", "x509"],
                capture_output=True,
                check=False,
            )
            if result.returncode:
                raise SigningError(f"importing the certificate: {failure(result)}")
            # -T "" leaves the access list empty; without -T, macOS would
            # trust /usr/bin/security, which can sign data with the key
            # (security cms -S) without asking. The passphrase only guards
            # the temporary file and is used for this one import.
            trusted = [arg for app in allow for arg in ("-T", app)] or ["-T", ""]
            result = subprocess.run(
                [
                    SECURITY,
                    "import",
                    wrapped,
                    "-k",
                    keychain,
                    "-t",
                    "priv",
                    "-f",
                    "pkcs8",
                    "-w",
                    "-x",
                    *trusted,
                    "-P",
                    passphrase,
                ],
                capture_output=True,
                check=False,
            )
            if result.returncode:
                subprocess.run(
                    [SECURITY, "delete-certificate", "-Z", sha1, keychain],
                    capture_output=True,
                    check=False,
                )
                raise SigningError(f"importing the private key: {failure(result)}")
    except OSError as exc:
        raise SigningError(str(exc)) from exc
    finally:
        os.umask(mask)
    if find_identity(keychain, name, prefer=sha1) != sha1:
        raise SigningError("the new certificate and key do not form an identity")
    return sha1


def ensure_identity(keychain=None, echo=print, prefer=None):
    """The Diskline signing identity's SHA-1, created on first use; None when
    it cannot be created."""
    keychain = keychain or login_keychain()
    found = find_identity(keychain, prefer=prefer, echo=echo)
    if found:
        return found
    echo(
        f'Creating the "{IDENTITY}" certificate in your keychain, so Full Disk '
        "Access survives scanner rebuilds."
    )
    try:
        return create_identity(keychain)
    except SigningError as exc:
        echo(f"Could not create the signing certificate: {exc}")
        return None


def designated_requirement(path):
    """path's designated requirement as text, or None. An ad-hoc signature's
    is implicit, which codesign prints as a comment."""
    result = subprocess.run(
        [CODESIGN, "-d", "-r-", str(path)], capture_output=True, text=True, check=False
    )
    for line in (result.stdout + result.stderr).splitlines():
        line = line.removeprefix("# ")
        if line.startswith("designated => "):
            return line.removeprefix("designated => ").strip()
    return None


def hardened(path, arch=None):
    """Whether path (its arch slice, by default this Mac's) is signed with the
    hardened runtime, as codesign -dv reports it."""
    result = subprocess.run(
        [CODESIGN, "-d", "--verbose=1", *(["--arch", arch] if arch else []), str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    match = CODE_FLAGS.search(result.stdout + result.stderr)
    return (
        result.returncode == 0
        and match is not None
        and "runtime" in match[1].split(",")
    )


def signer_of(path, identifier=IDENTIFIER, requirement=None):
    """Who path's designated requirement trusts: a certificate SHA-1 when it
    is identifier plus that certificate, "adhoc" when it pins the build's
    hash, None otherwise (unsigned, or another kind of requirement)."""
    requirement = requirement or designated_requirement(path)
    if requirement is None:
        return None
    match = LEAF_REQUIREMENT.match(requirement)
    if match:
        return match[2].upper() if match[1] == identifier else None
    return "adhoc" if requirement.startswith("cdhash ") else None


def sign_with(path, identifier, keychain, identity, echo):
    """Sign with the identity; return None on success, else the reason."""
    requirement = (
        f'designated => identifier "{identifier}" and '
        f'certificate leaf = H"{identity.lower()}"'
    )
    echo(
        f'Signing {Path(path).name} with "{IDENTITY}". macOS asks for your login '
        "password: type it and click Allow. Do not click Always Allow, which lets "
        "any program sign as Diskline without asking. Allow only a prompt that "
        "appears now, while ./diskline install runs in your terminal: any program "
        "can show the same prompt."
    )
    started = time.monotonic()
    result = subprocess.run(
        [
            CODESIGN,
            "--force",
            "--sign",
            identity,
            "--keychain",
            str(keychain),
            "--identifier",
            identifier,
            *RUNTIME,
            "--timestamp=none",
            f"-r={requirement}",
            str(path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed = time.monotonic() - started
    if result.returncode:
        return failure(result)
    verified = subprocess.run(
        [CODESIGN, "--verify", "--strict", str(path)], capture_output=True, check=False
    )
    if verified.returncode:
        return f"the signature does not verify: {failure(verified)}"
    # Never accept anything weaker than identifier plus certificate: an
    # identifier-only requirement would let any binary claim the access.
    if signer_of(path, identifier) != identity.upper():
        return "its designated requirement is not this certificate"
    if not hardened(path):
        return "it is not signed with the hardened runtime"
    if elapsed < UNATTENDED_SECONDS:
        echo(
            "codesign signed without asking for your password, so the key lets "
            "codesign use it freely (Always Allow). Any program can then sign as "
            "Diskline and inherit its Full Disk Access. To get the prompt back, open "
            f'Keychain Access, find the "{IDENTITY}" certificate in the login '
            "keychain, open its private key's Get Info › Access Control and remove "
            "codesign."
        )
    return None


LOOKUP = object()


def sign(path, identifier=IDENTIFIER, keychain=None, identity=LOOKUP, echo=print):
    """Sign path with the local Diskline identity, so the designated
    requirement is identifier plus this certificate and survives rebuilds.
    Without the identity (None, or none can be created), or when the password
    prompt is cancelled, sign ad-hoc, which pins the requirement to this
    exact build. Returns the identity's SHA-1 or "adhoc".

    codesign rewrites path: sign a copy and rename it into place, since macOS
    kills a running signed binary that is rewritten."""
    keychain = keychain or login_keychain()
    if identity is LOOKUP:
        identity = ensure_identity(keychain, echo)
    if identity:
        reason = sign_with(path, identifier, keychain, identity, echo)
        if reason is None:
            return identity
        echo(f'Could not sign {Path(path).name} with "{IDENTITY}": {reason}')
    result = subprocess.run(
        [
            CODESIGN,
            "--force",
            "--sign",
            "-",
            "--identifier",
            identifier,
            *RUNTIME,
            str(path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        raise SigningError(f"ad-hoc signing {Path(path).name}: {failure(result)}")
    if not hardened(path):
        raise SigningError(
            f"ad-hoc signing {Path(path).name}: no hardened runtime in the signature"
        )
    echo(
        f"{Path(path).name} is ad-hoc signed instead, so Full Disk Access has to be "
        "granted again after every rebuild. Run ./diskline install again to retry."
    )
    return "adhoc"


# ---- scanner build ---------------------------------------------------------


def build_digest():
    return sha256(SOURCE.read_bytes() + " ".join(CFLAGS + LDFLAGS).encode())


def developer_tools():
    """Whether clang is installed. /usr/bin/clang exists either way: without
    the Command Line Tools it only offers to install them."""
    try:
        result = subprocess.run(
            ["/usr/bin/xcode-select", "-p"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    folder = Path(result.stdout.strip())
    return result.returncode == 0 and any(
        (folder / p).is_file()
        for p in ("usr/bin/clang", "Toolchains/XcodeDefault.xctoolchain/usr/bin/clang")
    )


def compile_scanner(output):
    # Link under the final file name (output is always .../Diskline): macOS
    # lists the scanner under Full Disk Access by that name, and the linker's
    # signature takes its identifier from it, so builds made in different
    # folders are identical.
    subprocess.run(
        ["/usr/bin/clang", *CFLAGS, SOURCE, *LDFLAGS, "-o", output], check=True
    )


def verified_prebuilt():
    """native/prebuilt/Diskline's bytes and None when they can stand in for a
    build of native/probe.c (this exact source and these flags), else None and
    why not. The file is read once: the bytes checked are the bytes returned,
    so they are what gets installed.

    The record next to the binary is not a signature. It shows the binary,
    source and flags belong together, but whoever can change the binary can
    change the record too: using the prebuilt copy trusts the repository's
    history (build-scanner --check verifies it with the same toolchain)."""
    try:
        record = json.loads(PREBUILT_RECORD.read_text())
        data = PREBUILT.read_bytes()
    except (OSError, ValueError):
        return None, "there is no prebuilt scanner"
    if not isinstance(record, dict):
        return None, "the prebuilt scanner's record is not readable"
    if record.get("source_sha256") != sha256(SOURCE.read_bytes()):
        return None, (
            "the prebuilt scanner was built from another version of native/probe.c"
        )
    if record.get("flags") != CFLAGS + LDFLAGS:
        return None, "the prebuilt scanner was built with other compiler flags"
    if record.get("binary_sha256") != sha256(data):
        return None, "the prebuilt scanner does not match its record"
    if platform.machine() not in record.get("archs", ()):
        return None, f"the prebuilt scanner has no {platform.machine()} code"
    return data, None


def prebuilt_problem():
    """Why native/prebuilt cannot stand in for a build of native/probe.c, or
    None when it can."""
    return verified_prebuilt()[1]


def produce(output, echo):
    """Build the scanner from source when clang is installed, else write the
    prebuilt one if it was built from this exact source. Returns the origin."""
    if developer_tools():
        try:
            compile_scanner(output)
            return "source"
        except subprocess.CalledProcessError as exc:
            if prebuilt_problem():
                raise
            echo(
                f"Building the scanner failed (clang exit status {exc.returncode}); "
                "using the prebuilt copy, built from the same source."
            )
    data, problem = verified_prebuilt()
    if problem:
        raise SystemExit(
            f"Cannot install the scanner: {problem}. Install the Xcode Command Line "
            "Tools with xcode-select --install, then run ./diskline install again."
        )
    Path(output).write_bytes(data)
    return "prebuilt"


def read_stamp():
    try:
        stamp = json.loads(SCANNER_STAMP.read_text())
    except (OSError, ValueError):
        return {}
    return stamp if isinstance(stamp, dict) else {}


def build_probe(keychain=None, echo=print):
    """Install native/Diskline when its source or flags changed, or when it is
    not signed with the local identity and the hardened runtime yet. Returns
    whether it changed.

    Unchanged builds are left alone; with the identity a rebuild keeps Full
    Disk Access, without it (ad-hoc) a rebuild loses it. Only a binary built
    or verified just now is ever signed: native/Diskline itself is never
    signed again, since anything running as the owner can replace that file,
    and signing it would hand the replacement the scanner's access.

    On Linux, gcc builds native/probe_linux.c: no signing, no prebuilt copy."""
    if LINUX:
        return build_linux_probe()
    keychain = keychain or login_keychain()
    digest = build_digest()
    stamp = read_stamp()
    requirement = designated_requirement(SCANNER) if SCANNER.is_file() else None
    before = signer_of(SCANNER, requirement=requirement)
    identity = ensure_identity(keychain, echo, prefer=before)
    current = (
        SCANNER.is_file() and stamp.get("source") == digest and hardened(SCANNER)
    )
    if current and (identity is None or before == identity):
        return False
    work = PROJECT / "native/.build"
    work.mkdir(exist_ok=True)
    built = work / SCANNER.name
    built.unlink(missing_ok=True)
    # Also when only the signature needs to change (an ad-hoc or pre-runtime
    # build): build it again rather than sign the file that is there.
    origin = produce(built, echo)
    built.chmod(0o755)
    signer = sign(built, keychain=keychain, identity=identity, echo=echo)
    # Rename into place: macOS kills a signed binary rewritten in place.
    built.rename(SCANNER)
    SCANNER_STAMP.write_text(
        json.dumps(
            {"source": digest, "origin": origin, "signer": signer}, sort_keys=True
        )
    )
    # The scanner used to be built as native/probe.
    for old in ("probe", "probe.new", ".probe.sha256"):
        (PROJECT / "native" / old).unlink(missing_ok=True)
    # Full Disk Access holds while the designated requirement stays the same.
    if requirement is not None and designated_requirement(SCANNER) != requirement:
        echo(
            "The scanner's signature changed, so Full Disk Access granted to the "
            "earlier one no longer applies. Grant it once more: the service opens "
            "System Settings › Privacy & Security › Full Disk Access; switch "
            "Diskline off and on, or remove it with − and drag native/Diskline in."
            + (" Later rebuilds keep the access." if signer != "adhoc" else "")
        )
    return True


def build_linux_probe():
    """The Linux scanner (scan and size), with the same output as the Mac one,
    built with gcc whenever its source or flags change."""
    source = PROJECT / "native/probe_linux.c"
    flags = ["-Wall", "-Wextra", "-O2"]
    digest = sha256(source.read_bytes() + " ".join(flags).encode())
    if (
        SCANNER.is_file()
        and SCANNER_STAMP.is_file()
        and SCANNER_STAMP.read_text() == digest
    ):
        return False
    compiler = shutil.which("gcc") or shutil.which("cc")
    if not compiler:
        raise SystemExit("Needs gcc to build the scanner")
    work = PROJECT / "native/.build"
    work.mkdir(exist_ok=True)
    built = work / SCANNER.name
    built.unlink(missing_ok=True)
    subprocess.run([compiler, *flags, str(source), "-o", str(built)], check=True)
    built.rename(SCANNER)
    SCANNER_STAMP.write_text(digest)
    return True


def machine_archs(path):
    result = subprocess.run(
        ["/usr/bin/lipo", "-archs", str(path)],
        capture_output=True,
        text=True,
        check=True,
    )
    return sorted(result.stdout.split())


def toolchain():
    def first_line(args):
        result = subprocess.run(args, capture_output=True, text=True, check=False)
        return result.stdout.strip().splitlines()[0] if result.stdout.strip() else None

    return {
        "clang": first_line(["/usr/bin/clang", "--version"]),
        "sdk": first_line(["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-version"]),
    }


def build_scanner(check=False, echo=print):
    """Developer command. Rebuild native/prebuilt/Diskline and its record from
    native/probe.c; with check, rebuild and compare with the committed copy
    instead, so a reviewer can confirm the binary is that source. Returns the
    exit status."""
    if not developer_tools():
        raise SystemExit(
            "build-scanner needs the Xcode Command Line Tools: xcode-select --install"
        )
    with tempfile.TemporaryDirectory(prefix="diskline-scanner-") as tmp:
        built = Path(tmp) / SCANNER.name
        compile_scanner(built)
        data = built.read_bytes()
        record = {
            "source_sha256": sha256(SOURCE.read_bytes()),
            "flags": CFLAGS + LDFLAGS,
            "binary_sha256": sha256(data),
            "archs": machine_archs(built),
            "toolchain": toolchain(),
        }
        if not check:
            PREBUILT.parent.mkdir(exist_ok=True)
            staged = PREBUILT.with_name(PREBUILT.name + ".new")
            staged.write_bytes(data)
            staged.chmod(0o755)
            staged.rename(PREBUILT)
            PREBUILT_RECORD.write_text(
                json.dumps(record, indent=2, sort_keys=True) + "\n"
            )
            echo(
                f"Wrote {PREBUILT.relative_to(PROJECT)} (sha256 {record['binary_sha256']})"
            )
            return 0
    try:
        committed = json.loads(PREBUILT_RECORD.read_text())
        committed_binary = sha256(PREBUILT.read_bytes())
    except (OSError, ValueError):
        echo("There is no prebuilt scanner to check.")
        return 1
    if committed_binary != committed.get("binary_sha256"):
        echo(f"{PREBUILT.relative_to(PROJECT)} does not match its record.")
        return 1
    if committed.get("source_sha256") != record["source_sha256"]:
        echo(
            "The prebuilt scanner is stale: native/probe.c changed. Run ./diskline build-scanner."
        )
        return 1
    if committed.get("flags") != record["flags"]:
        echo(
            "The prebuilt scanner was built with other flags. Run ./diskline build-scanner."
        )
        return 1
    if committed_binary == record["binary_sha256"]:
        echo(
            f"The prebuilt scanner is a build of native/probe.c (sha256 {committed_binary})."
        )
        return 0
    echo(
        f"The prebuilt scanner differs from this build (sha256 {record['binary_sha256']})."
    )
    if committed.get("toolchain") != record["toolchain"]:
        echo(
            f"It was built with {committed.get('toolchain')}, this build with "
            f"{record['toolchain']}; compare with the recorded toolchain."
        )
    return 1


def app_info(dashboard):
    """Info.plist of Diskline.app. LSUIElement keeps it out of the Dock until
    its window opens; DisklineURL is the only address it talks to."""
    version = tomllib.loads((PROJECT / "pyproject.toml").read_text())["project"][
        "version"
    ]
    return {
        "CFBundleIdentifier": menubar.BUNDLE_ID,
        "CFBundleName": "Diskline",
        "CFBundleDisplayName": "Diskline",
        "CFBundleExecutable": "Diskline",
        "CFBundleIconFile": "AppIcon",
        "CFBundlePackageType": "APPL",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleShortVersionString": version,
        "CFBundleVersion": version,
        "LSUIElement": True,
        "LSMinimumSystemVersion": "14.0",
        "LSApplicationCategoryType": "public.app-category.utilities",
        "NSHighResolutionCapable": True,
        # Plain http to 127.0.0.1 only; nothing else is allowed.
        "NSAppTransportSecurity": {"NSAllowsLocalNetworking": True},
        "DisklineURL": dashboard,
    }


def build_app(app=None, stamp=APP_STAMP, dashboard=None):
    """Build Diskline.app (native/menubar) with swiftc, ad-hoc signed, only
    when its sources, flags or Info.plist changed. Returns True when built,
    False when it is up to date, and None when it needs building but the
    Command Line Tools are missing: install then skips the app, since
    /usr/bin/swiftc without them only opens macOS's "install developer tools"
    dialog."""
    app = Path(app or menubar.app_path())
    sources = sorted(APP_SOURCES.glob("*.swift"))
    flags = [
        "-O",
        "-swift-version",
        "6",
        "-parse-as-library",
        "-target",
        f"{platform.machine()}-apple-macos14.0",
    ]
    info = plistlib.dumps(app_info(dashboard or url(PORT)))
    digest = hashlib.sha256()
    for source in sources:
        digest.update(source.name.encode() + b"\0" + source.read_bytes() + b"\0")
    if APP_ICON.is_file():
        digest.update(APP_ICON.name.encode() + b"\0" + APP_ICON.read_bytes() + b"\0")
    digest.update(" ".join(flags).encode() + b"\0" + info)
    digest = digest.hexdigest()
    if (
        (app / APP_EXECUTABLE).is_file()
        and (app / "Contents/Info.plist").is_file()
        and (not APP_ICON.is_file() or (app / APP_ICON_DEST).is_file())
        and stamp.is_file()
        and stamp.read_text() == digest
    ):
        return False
    if not developer_tools():
        print(
            "Menu bar app skipped: building it needs the Xcode Command Line Tools "
            "(xcode-select --install). The dashboard works without it.",
            file=sys.stderr,
        )
        return None
    work = PROJECT / "native/.build/menubar"
    work.mkdir(parents=True, exist_ok=True)
    binary = work / "Diskline"
    binary.unlink(missing_ok=True)
    subprocess.run(["/usr/bin/swiftc", *flags, "-o", binary, *sources], check=True)
    # Assemble next to the app, so the swap below is a rename on one volume:
    # macOS kills a signed binary rewritten in place, and a running copy
    # keeps its old files until it quits.
    app.parent.mkdir(parents=True, exist_ok=True)
    staging = app.parent / f".{app.name}.new"
    old = app.parent / f".{app.name}.old"
    shutil.rmtree(staging, ignore_errors=True)
    (staging / APP_EXECUTABLE).parent.mkdir(parents=True)
    shutil.copy2(binary, staging / APP_EXECUTABLE)
    (staging / "Contents/Info.plist").write_bytes(info)
    (staging / "Contents/PkgInfo").write_text("APPL????")
    if APP_ICON.is_file():
        (staging / APP_ICON_DEST).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(APP_ICON, staging / APP_ICON_DEST)
    subprocess.run(
        [
            "/usr/bin/codesign",
            "--force",
            "--sign",
            "-",
            "--identifier",
            menubar.BUNDLE_ID,
            *RUNTIME,
            staging,
        ],
        check=True,
        capture_output=True,
    )
    shutil.rmtree(old, ignore_errors=True)
    if app.exists():
        app.rename(old)
    staging.rename(app)
    shutil.rmtree(old, ignore_errors=True)
    subprocess.run([LSREGISTER, "-f", app], check=False, capture_output=True)
    stamp.write_text(digest)
    return True


def app_pattern(app):
    """A pkill -f pattern for the app's executable and its arguments only."""
    exe = str(app / APP_EXECUTABLE)
    return "^" + re.sub(r"([.^$*+?()\[\]{}|\\])", r"\\\1", exe) + "( |$)"


def quit_app(app):
    """Stop copies of the app that launchd did not start (opened by hand).
    The pattern is the executable's full path, so the scanner, which is also
    called Diskline, is never matched."""
    pattern = app_pattern(app)
    subprocess.run(["/usr/bin/pkill", "-TERM", "-f", pattern], check=False)
    for _ in range(50):
        if subprocess.run(
            ["/usr/bin/pgrep", "-f", pattern], check=False, stdout=subprocess.DEVNULL
        ).returncode:
            return
        time.sleep(0.1)


def remove_app():
    """Remove Diskline.app and what it left in ~/Library."""
    app = menubar.app_path()
    quit_app(app)
    shutil.rmtree(app, ignore_errors=True)
    APP_STAMP.unlink(missing_ok=True)
    library = Path.home() / "Library"
    for folder in ("WebKit", "Caches", "HTTPStorages", "Saved Application State"):
        name = (
            f"{menubar.BUNDLE_ID}.savedState"
            if folder == "Saved Application State"
            else menubar.BUNDLE_ID
        )
        shutil.rmtree(library / folder / name, ignore_errors=True)
    # Through cfprefsd, which caches the domain, then the file it leaves.
    subprocess.run(
        ["/usr/bin/defaults", "delete", menubar.BUNDLE_ID],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    (library / "Preferences" / f"{menubar.BUNDLE_ID}.plist").unlink(missing_ok=True)
    # Launch Services forgets the bundle.
    subprocess.run([LSREGISTER, "-u", app], check=False, capture_output=True)


# ---- service ---------------------------------------------------------------


def manage(action, forward_port=None):
    if LINUX:
        return manage_linux(action, forward_port)
    if sys.platform != "darwin" or os.getuid() == 0:
        raise SystemExit("Run on macOS as the logged-in user, not root")
    domain = f"gui/{os.getuid()}"
    directory = Path.home() / "Library/LaunchAgents"

    def remove(label):
        subprocess.run(
            ["launchctl", "bootout", f"{domain}/{label}"],
            check=False,
            stderr=subprocess.DEVNULL,
        )
        (directory / f"{label}.plist").unlink(missing_ok=True)

    # Earlier versions shared the dashboard through a Tunnel agent; it is retired.
    remove(LEGACY_TUNNEL)
    if action == "stop":
        remove(MONITOR)
        remove(menubar.LABEL)
        remove_app()
        return
    build_probe()
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.mkdir(parents=True, exist_ok=True)
    services = [
        (
            MONITOR,
            "monitor",
            [str(PROJECT / "diskline"), "serve", "--port", str(PORT)],
            {"KeepAlive": True, "ThrottleInterval": 60},
        ),
    ]
    # The menu bar app is optional: the dashboard works without it.
    rebuilt = None
    try:
        rebuilt = build_app()
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = getattr(exc, "stderr", None) or b""
        print(
            f"Menu bar app not built: {exc} {detail.decode(errors='replace')}",
            file=sys.stderr,
        )
    if rebuilt is not None:
        services.append(
            (
                menubar.LABEL,
                "menubar",
                [str(menubar.app_path() / APP_EXECUTABLE), "--agent"],
                # Started at login; restarted only after a crash, so Quit
                # lasts until the next login. It quits itself when the owner
                # switches the item off.
                {
                    "KeepAlive": {"SuccessfulExit": False},
                    "ThrottleInterval": 30,
                    "LimitLoadToSessionType": "Aqua",
                    "ProcessType": "Interactive",
                },
            )
        )
    for label, short, args, extra in services:
        file = directory / f"{label}.plist"
        settings = {
            "Label": label,
            "ProgramArguments": args,
            "RunAtLoad": True,
            **extra,
            "StandardOutPath": str(STATE / f"{short}.log"),
            "StandardErrorPath": str(STATE / f"{short}.log"),
        }
        previous = plistlib.loads(file.read_bytes()) if file.exists() else None
        running = (
            subprocess.run(
                ["launchctl", "print", f"{domain}/{label}"],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).returncode
            == 0
        )
        if previous == settings and running:
            # Load updated code; the menu bar app starts again if it was quit.
            restart = short == "monitor" or rebuilt
            subprocess.run(
                [
                    "launchctl",
                    "kickstart",
                    *(["-k"] if restart else []),
                    f"{domain}/{label}",
                ],
                check=True,
            )
            continue
        if running:
            subprocess.run(["launchctl", "bootout", f"{domain}/{label}"], check=True)
        file.write_bytes(plistlib.dumps(settings))
        subprocess.run(["launchctl", "bootstrap", domain, file], check=True)
    print(url(PORT))


def manage_linux(action, port):
    """systemd --user with lingering when available, otherwise cron lines
    marked "# diskline"; the dashboard is a 0600 socket for an ssh forward.
    There is no menu bar app, signing or prebuilt scanner on Linux."""
    import linux

    services = linux.manage(action, STATE, PROJECT, build_probe, port)
    if action != "install":
        return
    access = linux.access(
        STATE, PROJECT, services["forward_port"], HOME_LINK, str(HOME)
    )
    manager = "systemd --user" if services["manager"] == "systemd" else "cron"
    print(f"Monitor started through {manager}.")
    print(f"On the Mac, run: {access['remote']}")
    print(f"or: {access['forward']}")
    print(f"then open {access['url']}")
    print("MCP config: " + json.dumps(access["mcp"]))
