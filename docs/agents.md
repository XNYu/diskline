# MCP server and agents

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

MCP clients start the local program over stdio. An agent can do everything the dashboard does:

- **Read**: `disk_status`, `disk_history`, `folder_sizes`, `folder_changes`, `folder_history`, `largest_files`, `hidden_space`, `active_folders`, `top_writers`, `cleanup_rules`, `cleanup_targets`, `preview_cleanup`, `preview_trash`, `explain_path` and `cleanup_history`. `explain_path` says what deleting one file or folder would free and may lose, without a token.
- **Rules**: `draft_cleanup_rule` creates or revises a rule, always disabled; `delete_cleanup_rule` deletes a rule but no files; `enable_cleanup_rule` turns a rule on; `pause_cleanup_rule` turns it off.
- **Trash**: `move_to_trash` moves items to the Trash.
- **Scanning and access**: `request_scan` starts a full scan; `refresh_folder` re-reads one folder now; `set_protected_access` allows or stops scanning protected folders; `full_disk_access` checks the scanner's permission and can open its settings page.
- **Forecast and alerts**: `disk_forecast`, `recent_alerts` and `weekly_digest` read; `set_alert_settings` changes alert thresholds and deletes nothing.
- **Labels**: `folder_labels(category?, source?)` lists labels and categories with each folder's three sizes; `unlabeled_folders(min_size, limit)` lists the largest recorded folders no label covers, by their attributed size not in labelled subfolders, so clones do not inflate it (apps whole; the folders agents may not label, such as `~/Library/Application Support` or Documents, left out, though what is inside them is listed), for an agent to look into; `set_folder_label(path, label, category, note?)` and `remove_folder_label(path)` change agent labels. Their descriptions tell agents to investigate before labelling and not to guess. Labels also appear in `folder_sizes`, `folder_changes` and `largest_files` as `label`, `category`, `note`, `label_source` and `label_path`, and with `label_source` in the weekly digest and the hidden-space examples.

Path arguments accept `~`, `~/…` and absolute paths; `/` is the whole Data volume. `enable_cleanup_rule` and `move_to_trash` are off until the owner checks **Let agents enable cleanup rules, move items to the Trash, turn alerts off and allow protected folders** in the dashboard's Agent view. The same switch guards `set_protected_access` when it allows folders, and until it is on `set_alert_settings` can move a threshold to another non-zero value but cannot turn notifications or the digest off or set a check to 0. No MCP tool can change the switch, and every change is written to the history. The switch binds agents that only use Diskline's MCP tools: a program that can send local HTTP requests or run commands as you (a shell, curl, a browser-automation tool) can reach the dashboard like any local process. Actions that delete work in two steps, as on the dashboard: `enable_cleanup_rule` needs the token from a `preview_cleanup` of that exact rule version, and `move_to_trash` needs the token from `preview_trash`. Tokens work once and expire after 10 minutes. The monitor service picks up scan and access-check requests, usually within 15 seconds; a full scan is refused within 10 minutes of the last one. Without Full Disk Access, macOS asks the owner on screen before a protected folder is first read; with it, `set_protected_access` widens scanning without a prompt. Only the owner can grant Full Disk Access, in System Settings. Every enable, pause and Trash move made by an agent is written to the history, marked as the agent's. Most MCP clients ask before running a tool that is not read-only; keep `enable_cleanup_rule` and `move_to_trash` off auto-approve lists for unattended runs.

## Git worktrees and agents

`list_worktrees` discovers repositories from recorded home folders and their
ancestors, then reads Git's linked-worktree registry. `inspect_worktree`
supplies live Git, local-file and process evidence. The agent should combine
it with task/conversation context; a merged commit is not proof the worktree
is no longer needed. Discovery can be partial, and never fetches.

`preview_worktree_cleanup` and `remove_worktree` are a separate, explicitly
confirmed operation under the existing agent-removal permission. Non-force
Git removal keeps the branch but permanently removes the directory. Dirty,
ignored, locked, active, detached, submodule or incompletely checked worktrees
are kept. See [the review procedure](worktree-review.md) for the client
scheduler prompt, scope, limits and execution checks.
