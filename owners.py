"""Short owner or purpose labels for well-known paths: the built-in labels.

A pattern covers its folder and everything below it. Patterns starting with
~/ are relative to the home folder; segments may use shell globs (* ? [..]).
When several patterns match, the one with the most segments wins, so
~/.npm/_logs beats ~/.npm. Matching ignores case, as APFS does by default;
on Linux, where file names are case-sensitive, it does not.
The owner's and agents' own labels live in the database (labels.py) and win
over a built-in on the same folder.
"""

from __future__ import annotations

import fnmatch
import functools

from storage import LINUX

# How names compare: APFS ignores case by default, Linux file systems do not.
fold = str if LINUX else str.casefold

# Every label has one of these categories, built-in or not. managed and apps
# came with open labels: IT-managed data is neither cache nor system, and app
# data is the most common unlabelled space in ~/Library/Application Support.
CATEGORIES = {
    "cache": "Rebuilt when needed",
    "build": "Build output and workspaces",
    "tools": "Installed tools and runtimes",
    "ai": "AI agents and models",
    "containers": "VM and container data",
    "apps": "App data and settings",
    "backup": "Backups",
    "personal": "Your own data",
    "temp": "Temporary files",
    "system": "macOS",
    "managed": "Managed by IT or security software",
    # Set by path claims (claims.py): a folder an agent made for a task.
    "agent-work": "Folders agents claimed for a task",
}
# (pattern, label, category) or (pattern, label, category, note).
PATTERNS = (
    # Package managers and language caches
    ("~/.cache/uv", "uv cache", "cache"),
    ("~/Library/Caches/uv", "uv cache", "cache"),
    ("~/.local/share/uv", "uv Pythons and tools", "tools"),
    ("~/.npm", "npm cache", "cache"),
    ("~/.npm/_logs", "npm logs", "cache"),
    ("~/Library/pnpm", "pnpm store", "cache"),
    ("~/.pnpm-store", "pnpm store", "cache"),
    ("~/.local/share/pnpm", "pnpm store", "cache"),
    ("~/Library/Caches/Yarn", "Yarn cache", "cache"),
    ("~/.yarn", "Yarn", "cache"),
    ("~/.nvm", "Node versions (nvm)", "tools"),
    ("~/.gradle", "Gradle", "cache"),
    ("~/.gradle/caches", "Gradle cache", "cache"),
    ("~/.m2", "Maven repository", "cache"),
    ("~/.cargo", "Rust cargo", "tools"),
    ("~/.rustup", "Rust toolchains", "tools"),
    ("~/go/pkg/mod", "Go modules", "cache"),
    ("~/Library/Caches/pip", "pip cache", "cache"),
    ("~/.cache/pip", "pip cache", "cache"),
    ("~/Library/Caches/Homebrew", "Homebrew downloads", "cache"),
    ("/opt/homebrew", "Homebrew", "tools"),
    ("/nix", "Nix store", "tools"),
    ("/usr/local/Homebrew", "Homebrew", "tools"),
    ("/usr/local/Cellar", "Homebrew", "tools"),
    ("~/Library/Caches/ms-playwright", "Playwright browsers", "cache"),
    ("~/.cache/ms-playwright", "Playwright browsers", "cache"),
    ("~/.cache/puppeteer", "Puppeteer browsers", "cache"),
    # AI agents and models
    ("~/.claude*", "Claude Code", "ai"),
    ("~/Library/Application Support/Claude", "Claude app", "ai"),
    ("~/Library/Application Support/Claude/vm_bundles", "Claude app VM", "ai"),
    ("~/.codex", "Codex", "ai"),
    ("~/.michi*", "Michi", "ai"),
    ("~/.michi*/backups", "Michi backups", "backup"),
    ("~/.ollama", "Ollama models", "ai"),
    ("~/.cache/huggingface", "Hugging Face models", "ai"),
    # Apple developer tools
    ("~/Library/Developer/Xcode/DerivedData", "Xcode DerivedData", "build"),
    ("~/Library/Developer/Xcode/Archives", "Xcode archives", "backup"),
    ("~/Library/Developer/Xcode/*DeviceSupport", "Xcode device support", "cache"),
    ("~/Library/Developer/CoreSimulator", "iOS simulators", "tools"),
    ("~/Library/Developer/CoreSimulator/Caches", "Simulator caches", "cache"),
    ("/Library/Developer/CoreSimulator", "Simulator runtimes", "tools"),
    ("/Library/Developer/CommandLineTools", "Command Line Tools", "tools"),
    ("/Applications/Xcode*.app", "Xcode", "tools"),
    # Containers and VMs
    ("~/Library/Containers/com.docker.docker", "Docker Desktop data", "containers"),
    ("~/Library/Group Containers/group.com.docker", "Docker Desktop", "containers"),
    ("~/.orbstack", "OrbStack", "containers"),
    ("~/Library/Group Containers/*.dev.orbstack", "OrbStack data", "containers"),
    ("~/.colima", "Colima VM", "containers"),
    ("~/.local/share/containers", "Podman", "containers"),
    ("/var/lib/docker", "Docker data", "containers"),
    ("~/.local/share/docker", "Docker data (rootless)", "containers"),
    # Personal data and backups
    ("~/Library/Application Support/MobileSync", "iPhone and iPad backups", "backup"),
    ("~/Pictures/*.photoslibrary", "Photos library", "personal"),
    ("~/Library/Mail", "Mail", "personal"),
    ("~/Library/Containers/com.apple.mail", "Mail", "personal"),
    ("~/Library/Messages", "Messages", "personal"),
    ("~/.Trash", "Trash", "personal"),
    ("~/.local/share/Trash", "Trash", "personal"),
    # Browsers
    ("~/Library/Caches/Google/Chrome", "Chrome cache", "cache"),
    ("~/Library/Application Support/Google/Chrome", "Chrome profile", "personal"),
    (
        "/private/var/folders/*/*/*/com.google.Chrome.code_sign_clone",
        "Chrome update copy",
        "temp",
    ),
    ("~/Library/Caches/Firefox", "Firefox cache", "cache"),
    ("~/Library/Application Support/Firefox", "Firefox profile", "personal"),
    ("~/Library/Caches/Microsoft Edge", "Edge cache", "cache"),
    ("~/Library/Caches/BraveSoftware", "Brave cache", "cache"),
    ("~/Library/Caches/com.apple.Safari", "Safari cache", "cache"),
    # Common macOS IT-managed and system-downloaded folders
    (
        "/Library/Application Support/CrowdStrike/Falcon/Downloads",
        "CrowdStrike Falcon downloads",
        "managed",
        "Managed by IT security software; don't delete.",
    ),
    (
        "~/Library/Application Support/JetBrains",
        "JetBrains IDE data",
        "tools",
        "Settings, plugins and IDEs from JetBrains Toolbox; remove old versions in JetBrains Toolbox.",
    ),
    (
        "~/Library/Caches/JetBrains",
        "JetBrains IDE caches",
        "cache",
        "Indexes the IDE rebuilds; old versions' folders can go.",
    ),
    (
        "/Library/Application Support/com.apple.idleassetsd",
        "Aerial wallpaper downloads",
        "system",
        "Remove downloaded aerials in System Settings › Wallpaper.",
    ),
    (
        "/Library/Application Support/com.apple.wallpaper",
        "Wallpaper downloads",
        "system",
        "Remove downloaded wallpapers in System Settings › Wallpaper.",
    ),
    (
        "~/Library/Application Support/com.apple.wallpaper",
        "Wallpaper downloads",
        "system",
        "Remove downloaded wallpapers in System Settings › Wallpaper.",
    ),
    (
        "/Library/Application Support/com.apple.TVIdleScreen",
        "Screen saver downloads",
        "system",
        "Remove downloaded aerials in System Settings › Wallpaper.",
    ),
    ("~/Library/Logs/OneDrive", "OneDrive logs", "cache", "OneDrive's own logs."),
    # Broad areas, used only when nothing more specific matches
    ("~/Library/Caches", "App caches", "cache"),
    ("~/Library/Logs", "App logs", "cache"),
    ("/private/var/folders", "macOS temp and caches", "temp"),
    ("/private/var/vm", "Sleep image and swap", "system"),
    ("/System/Library/AssetsV2", "macOS downloaded assets", "system"),
)


def _home():
    import space  # space imports this module; import late to avoid a cycle

    return space.home_key()


@functools.lru_cache(maxsize=8)
def _compiled(home):
    rules = []
    for pattern, label, category, *note in PATTERNS:
        shown = pattern
        if pattern == "~" or pattern.startswith("~/"):
            pattern = home + pattern[1:]
        parts = tuple(fold(p) for p in pattern.split("/") if p)
        globbed = tuple(any(c in p for c in "*?[") for p in parts)
        found = {
            "label": label,
            "category": category,
            "note": note[0] if note else None,
            "pattern": shown,
        }
        rules.append((parts, globbed, found))
    # Most segments first; among equals, fewer globs first.
    rules.sort(key=lambda r: (-len(r[0]), sum(r[1])))
    return tuple(rules)


def match(path, category=None):
    """The most specific built-in covering path (a Data-volume path such as
    /Users/me/.npm), only of that category when given: {"label", "category",
    "note", "pattern", "depth"}, where depth is the pattern's number of
    segments, or None."""
    if not isinstance(path, str) or not path.startswith("/"):
        return None
    parts = [fold(p) for p in path.split("/") if p]
    for pattern, globbed, found in _compiled(_home()):
        if len(pattern) > len(parts):
            continue
        if category is not None and found["category"] != category:
            continue
        if all(
            fnmatch.fnmatchcase(part, want) if glob else part == want
            for part, want, glob in zip(parts, pattern, globbed)
        ):
            return dict(found, depth=len(pattern))
    return None


def below(path, category=None):
    """A built-in (of that category when given) that sits strictly inside
    path, so a label on path would cover the folders around it, or None."""
    if not isinstance(path, str) or not path.startswith("/"):
        return None
    parts = [fold(p) for p in path.split("/") if p]
    for pattern, globbed, found in _compiled(_home()):
        if len(pattern) <= len(parts):
            continue
        if category is not None and found["category"] != category:
            continue
        if all(
            fnmatch.fnmatchcase(part, want) if glob else part == want
            for part, want, glob in zip(parts, pattern, globbed)
        ):
            return dict(found, depth=len(pattern))
    return None


def label(path):
    """{"label", "category"} of the built-in covering path, or None."""
    found = match(path)
    return {"label": found["label"], "category": found["category"]} if found else None


def builtins():
    """Every built-in as {"pattern", "label", "category", "note"}."""
    return [
        {
            "pattern": pattern,
            "label": label,
            "category": category,
            "note": note[0] if note else None,
        }
        for pattern, label, category, *note in PATTERNS
    ]


def attach(entries):
    """Add label, category, note, label_source and label_path (all None when
    unknown) to each entry dict in place: the owner's and agents' labels, and
    the built-ins (labels.attach)."""
    import labels  # labels imports this module

    return labels.attach(entries)
