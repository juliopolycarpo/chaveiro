# Configuration

One TOML file, read at start and again on `chaveiro reload`.

| System | File |
| --- | --- |
| Linux | `~/.config/chaveiro/config.toml` |
| Windows | `%APPDATA%\chaveiro\config.toml` |

`chaveiro-agent --config <file>` reads another file. A missing file is an empty
configuration: the agent runs and serves no key.

A file with a problem is refused whole, and every problem is reported with the place it was
found (`keys.infra.gate: expected none | confirm | passphrase ...`). At start the agent
exits; on reload it keeps running with the configuration it had. Unknown tables and fields
are problems too, so a typo never turns into a silent default.

## Example

```toml
[agent]
prompt_timeout = "90s"
burst = "30s"

[keys.infra]                      # asks once a day, then one click per use
path = "~/.ssh/id_ed25519_infra"
gate = "confirm"
retain = "8h"
relock_on = ["screen-lock", "suspend"]
origins = ["local", "forwarded:*.example.com"]

[keys.git]                        # passphrase once, then free until logout
path = "~/.ssh/id_ed25519_git"
gate = "none"

[keys.legacy]                     # passphrase on every use
path = "~/.ssh/id_rsa_legacy"
gate = "passphrase"
```

Keys are offered to `ssh` in the order they appear in the file. Servers count every key
offered against their attempt limit, so put the ones you use most first.

## `[agent]`

| Field | Default | Meaning |
| --- | --- | --- |
| `prompt_timeout` | `90s` | How long a dialog waits before it denies. Between `5s` and `110s`: `sshd` gives a login 120 s. |
| `burst` | `30s` | How long "allow this process" lasts. At most `5m`. |
| `prompter` | the bundled `chaveiro-prompt` | A program to run instead. It has to speak the [prompter contract](../crates/chaveiro-prompt-proto/README.md). Read at start only. |

## `[keys.<name>]`

The name is yours: it is what the dialog, `chaveiro ssh keys` and the audit log show.

| Field | Default | Meaning |
| --- | --- | --- |
| `path` | required | An OpenSSH private key file. `~/` is your home directory. |
| `gate` | `confirm` | What every signature requires: `none`, `confirm` (one click) or `passphrase` (typed again every time). |
| `retain` | by gate | How long the decrypted key stays in memory after the passphrase: `never`, a duration, or `session` (until the agent stops, which happens at logout). |
| `max_retain` | `retain` | The longest time the dialog may offer. The dialog lets you pick less, never more. |
| `relock_on` | none | Events that lock the key again: `screen-lock`, `suspend`, `logout`. |
| `origins` | `["local"]` | Where requests may come from. See below. |
| `burst` | `true` for `confirm` | Whether the dialog offers "allow this process for 30 s". |
| `prompt` | `any` | `gui-only` refuses the request when no graphical session can show the dialog. |
| `allow_unencrypted` | `false` | Load a key file that has no passphrase. Logged as a warning; cannot be combined with `gate = "passphrase"`. |

The gate decides the default retention, and the three combinations are the profiles the
defaults are built around:

| Gate | Default `retain` | What you live with |
| --- | --- | --- |
| `confirm` | `8h` | Passphrase on the first use of the day, one click on the next ones. |
| `none` | `session` | Passphrase once, nothing after that until logout. |
| `passphrase` | `never` (the only value accepted) | Passphrase on every use. The key exists decrypted only while it signs, and typing the passphrase is the approval. |

Durations are written `30s`, `15m`, `8h`, `90d`, or combined as `1h30m`.

### Origins

A request from an origin that is not listed is refused before any dialog opens.

| Value | Matches |
| --- | --- |
| `local` | A program on this machine. |
| `forwarded:<host>` | A program on a remote host you reached with `ssh -A`, where `<host>` is the name that host's key has in `known_hosts`. `*` and `?` are wildcards. A host on a port other than 22 is written as `known_hosts` writes it: `forwarded:[bastion.example.com]:2222`. |
| `forwarded:SHA256:<fingerprint>` | The same, by the fingerprint of the host key. |
| `unknown` | A client that does not say which connection it signs for: OpenSSH older than 8.9, or another SSH implementation. Local cannot be told from forwarded for these. |
| `wsl` | A program inside WSL, through the relay. |

The agent learns the origin from what `ssh` itself tells it (`session-bind@openssh.com`), not
from the request. A forwarded request names the host key of the server it came through; the
agent looks that key up in `~/.ssh/known_hosts`. For hashed entries it tries the host names
found in `~/.ssh/config` and in your exact `forwarded:<host>` rules. A host key it cannot
name matches no host pattern, only a fingerprint rule.

## `[vault]`

The table is read and validated. The agent does not serve vault keys yet.

| Field | Default | Meaning |
| --- | --- | --- |
| `server` | required | Base URL of the server. `http` is accepted for a loopback address only. |
| `email` | none | Fills in the login. |
| `lock_after` | `15m` | Idle time after which the vault locks. |
| `relock_on` | none | Events that lock the vault: `screen-lock`, `suspend`, `logout`. |
| `cli_gate` | `confirm` | What reading a secret from the command line requires: `none`, `confirm` or `master`. |
| `clipboard_clear` | `30s` | How long a copied secret stays on the clipboard. |
| `sync_interval` | `30m` | How often an unlocked vault syncs. At least `1m`. |

A key entry with `source = "vault"` names an SSH key item by `item_id`, `fingerprint` or
`item` (its name) and can only tighten the policy the item carries: a stricter gate, a
shorter retention, fewer origins.

## Locations

| What | Linux | Windows |
| --- | --- | --- |
| Configuration | `~/.config/chaveiro/` | `%APPDATA%\chaveiro\` |
| Audit log | `~/.local/state/chaveiro/audit.jsonl` | `%LOCALAPPDATA%\chaveiro\audit.jsonl` |
| Vault cache | `~/.cache/chaveiro/` | `%LOCALAPPDATA%\chaveiro\cache\` |
| Agent endpoint | `$XDG_RUNTIME_DIR/chaveiro/agent.sock` | `\\.\pipe\chaveiro-<user>-agent` |
| Control endpoint | `$XDG_RUNTIME_DIR/chaveiro/control.sock` | `\\.\pipe\chaveiro-<user>-control` |

The XDG variables are honoured on Linux. Each location can also be moved by itself, which is
how a second instance runs beside the real one:

| Variable | Moves |
| --- | --- |
| `CHAVEIRO_CONFIG_DIR` | `config.toml` |
| `CHAVEIRO_STATE_DIR` | the audit log |
| `CHAVEIRO_CACHE_DIR` | the vault cache |
| `CHAVEIRO_RUNTIME_DIR` | the sockets (Linux) |
| `CHAVEIRO_PIPE_PREFIX` | the pipe names (Windows) |
