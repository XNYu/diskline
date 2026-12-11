# Diskline

A personal disk dashboard and stdio MCP server for macOS and Linux hosts. Monitoring and cleanup share one local SQLite database. Runs as you, no administrator rights.

## Install

```sh
(command -v uv >/dev/null || brew install uv) && git clone https://github.com/XNYu/diskline.git ~/diskline && ~/diskline/diskline install && ~/diskline/diskline open
```

Update later with `git -C ~/diskline pull && ~/diskline/diskline install`. Other commands:

```sh
~/diskline/diskline open      # http://127.0.0.1:47811
~/diskline/diskline status
~/diskline/diskline stop      # removes the services and the app; history stays
~/diskline/diskline run --label ios -- xcodebuild build   # records the build's lowest free space
~/diskline/diskline run --need auto --strict -- make      # checks first; exit 75 when it won't fit
```

The command gets [uv](https://docs.astral.sh/uv/) from Homebrew if it is missing; without Homebrew, use [uv's installer](https://docs.astral.sh/uv/getting-started/installation/) first. The Xcode Command Line Tools (`xcode-select --install`) are needed to build the scanner from source and the menu bar app; without them, install uses the checked [prebuilt scanner](docs/scanner.md#prebuilt-scanner) and skips the app. Set `DISKLINE_PORT` to change the port.

Each new scanner build asks for your login password before signing (up to twice, once per architecture). Click **Allow**, never **Always Allow**, and only while `./diskline install` is running in your terminal ([why](docs/scanner.md#signing-the-scanner)). Then turn on **Diskline** under System Settings › Privacy & Security › Full Disk Access.

## Views

| View | What it shows |
|---|---|
| Overview | Capacity bar, free-space forecast, 24-hour changes, large files, top writers (processes or agents), builds and headroom, weekly digest, alerts |
| Space | Sunburst and list, three sizes per folder (Size, du, Frees), labels, 30-day history |
| Changes | What gained or freed space, with Replaced / Moved folding and a certainty glyph |
| Cleanup | Rules, previews, schedules, duplicate large files, alert thresholds, menu bar switch, history |
| Agent | Coding-agent sessions by bytes written, MCP config, agent permissions, path claims with their lease and reclaim review, agent labels with Undo |

The [menu bar app](docs/menubar.md) shows free space, a popover summary and the dashboard in its own window.

## MCP

Add Diskline to your agent, then ask it things like "what filled my disk this week?":

```sh
claude mcp add -s user diskline -- ~/diskline/diskline mcp                    # Claude Code
codex mcp add diskline -- ~/diskline/diskline mcp                             # Codex
```

Other clients take this JSON; the dashboard's Agent view shows it with your path filled in:

```json
{
  "mcpServers": {
    "diskline": {
      "command": "/absolute/path/to/diskline/diskline",
      "args": ["mcp"]
    }
  }
}
```

Agents can read everything, draft rules, label folders, claim the scratch folders they make (a lease that ends in your Trash review, never a deletion) and review Git worktrees. Enabling a rule, moving to the Trash, turning alerts off and allowing protected folders stay off until you allow them in the Agent view, and anything that deletes needs a one-time token from a preview. See [MCP server and agents](docs/agents.md) and [the worktree review procedure](docs/worktree-review.md).

## Linux

```sh
git clone https://github.com/XNYu/diskline.git ~/diskline && ~/diskline/diskline install   # on the host
./diskline remote my-linux-host   # on the Mac: ssh forward, opens http://127.0.0.1:47812
```

No network port on the host, only a 0600 Unix socket. See [Linux](docs/linux.md).

## Safety

- The dashboard listens only on `127.0.0.1`, checks Host on every request and Origin on every write.
- Full Disk Access goes only to the small native scanner, signed with a local certificate; Python never gets it.
- Starter cleanup rules are disabled. Manual removal moves to the Trash; credentials, standard folders and Library roots cannot be selected.
- Data and the audit log live in `~/Library/Application Support/Diskline/` (`~/.local/state/diskline/` on Linux).

## Docs

- [Dashboard](docs/dashboard.md): install details and each view
- [How it measures](docs/measuring.md): sizes, clones, incremental scans, hidden space, certainty
- [Cleanup](docs/cleanup.md): manual removal, duplicates and automatic rules
- [Forecast and alerts](docs/alerts.md)
- [Headroom for builds](docs/headroom.md): `diskline run`, peak need and the check before the next run
- [Labels](docs/labels.md)
- [Scanner](docs/scanner.md): signing and the prebuilt binary
- [Menu bar app](docs/menubar.md)
- [Tests](docs/testing.md): `.venv/bin/python -m unittest discover -s tests -v`

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE).
