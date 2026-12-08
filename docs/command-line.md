# Command line

Three programs:

| Program | What it is |
| --- | --- |
| `chaveiro-agent` | The daemon. It holds the keys, serves the ssh-agent protocol and asks before it signs. One per user. |
| `chaveiro` | Talks to the daemon. |
| `chaveiro-prompt` | The approval dialog. The daemon starts it for each question; you never run it yourself. |

## `chaveiro-agent`

```text
chaveiro-agent [--config <file>]
```

It stays in the foreground and logs to standard error. A second copy exits with status 3
and leaves the first one alone. `chaveiro stop`, `SIGTERM` and Ctrl+C all end it the same
way: keys wiped, sockets removed, exit status 0.

## `chaveiro`

```text
chaveiro status              How the agent is doing: endpoints, keys, problems
chaveiro ssh keys            The SSH keys with their state and policy
chaveiro ssh lock [<key>]    Lock one SSH key, or all of them
chaveiro ssh setup           How to point ssh at the agent
chaveiro vault               How the vault is doing: account, state, keys
chaveiro vault unlock        Unlock the vault; the agent asks for the master password
chaveiro vault lock          Lock the vault and every key it holds
chaveiro vault sync          Bring the vault from the server now
chaveiro vault login [<email>]
                             Log in on this device; the agent asks for the master password
chaveiro vault logout        Remove the account from this device
chaveiro log                 The latest entries of the audit log
chaveiro reload              Read the configuration and the keys again
chaveiro stop                Lock every key and stop the agent
chaveiro autostart           Whether the agent starts at login
chaveiro autostart enable    Start the agent at login, and now
chaveiro autostart disable   Stop starting it at login (a running agent keeps running)
```

`--json` prints machine-readable output for `status`, `ssh keys`, `vault` and `log`. Colour
is used on a terminal only, and never when `NO_COLOR` is set.

```console
$ chaveiro status
chaveiro-agent 0.1.0 · pid 79497 · up 2h 14m
  keys      2 served, 1 unlocked
  agent     /run/user/1000/chaveiro/agent.sock
  config    /home/ana/.config/chaveiro/config.toml
  prompter  /usr/bin/chaveiro-prompt
  hardened  2 measures in effect

problems
  old  (key file): expected a readable file at /home/ana/.ssh/id_old | received: No such file or directory (os error 2)

$ chaveiro ssh keys
NAME    TYPE      STATE            GATE        RETAIN  ORIGINS
infra   ED25519   unlocked 7h 59m  confirm     8h      local, forwarded:*.example.com
legacy  RSA 3072  locked           passphrase  never   local

$ chaveiro log -n 2
TIME (UTC)      RESULT   WHAT  KEY    FOR                               FROM   HOW         BY
12-07 21:02:17  allowed  sign  infra  login deploy at web1.example.com  local  passphrase  ssh (79510)
12-07 21:04:40  denied   sign  infra  signature git                     local  confirm     ssh-keygen (79733)
```

`chaveiro ssh keys --public` prints the public keys as `authorized_keys` lines.

`chaveiro reload` applies a changed configuration without stopping: settings, keys and
policies. A file with a problem changes nothing and the problems are printed. A key that is
unlocked stays unlocked, unless its new policy forbids that.

### The vault

These commands need a [`[vault]` section](configuration.md#vault) that names the server.
None of them sees the master password: the command asks the agent, the agent opens its
dialog, and the command waits for the outcome. Ctrl+C closes the dialog.

```console
$ chaveiro vault login ana@example.com
Type the master password in the chaveiro dialog. It asks for a code next if the account needs one.
Logged in as ana@example.com: the vault is unlocked, 2 SSH keys at hand.

$ chaveiro vault lock
The vault is locked.

$ chaveiro vault
vault https://vault.example.com
  state     locked
  account   ana@example.com
  ssh keys  2 SSH keys served

$ chaveiro vault unlock
Type the master password in the chaveiro dialog.
Vault unlocked: ana@example.com, 2 SSH keys at hand.
```

`vault login` downloads the vault and keeps an encrypted copy on this device, so later
unlocks work offline. The email can come from `email` in `[vault]` instead. A second step
is asked for in a dialog of its own: the code of an authenticator app, a code the server
emails, or the code it emails to confirm a device it has not seen. Other second factors
(Duo, YubiKey, passkeys) are not supported yet.

A login is refused before anything is sent when the server offers weaker key derivation
settings than this device knows for the account: a server that lies about them would get
a password hash that is cheap to guess. `--accept-kdf-change` goes on, for the case where
you changed them in the web vault yourself.

A signature with a key of a locked vault asks for the master password the same way, so
unlocking ahead is a convenience, not a requirement. A vault key is at hand exactly while
the vault is unlocked: `chaveiro vault lock` locks all of them, and so does
`chaveiro ssh lock` when it names one. `chaveiro vault logout` removes the offline copy
and the session; the keys of the vault are no longer served.

The agent brings the vault from the server after each unlock and every
[`sync_interval`](configuration.md#vault) while it stays unlocked, so a key added in the
web vault shows up by itself. `chaveiro vault sync` does it now and waits for the result.
Signatures go on while the server answers. A locked vault is not synced: the answer is
checked against the vault's own keys, which a locked vault does not have. When a sync
fails the copy on the device stays in use, and `chaveiro vault` says how old it is and
what went wrong:

```console
$ chaveiro vault
vault https://vault.example.com
  state     unlocked
  account   ana@example.com
  ssh keys  2 SSH keys served
  synced    2h 5m ago
  sync      failed: (server connection): expected an answer in time | received: a timeout
```

### Starting at login

`chaveiro autostart enable` registers the `chaveiro-agent` next to `chaveiro` and starts
it. Run it again after moving the programs: `chaveiro autostart` says when the registered
agent is not the one beside it. These commands work whether or not the agent runs.

- **Linux:** a systemd user unit, `~/.config/systemd/user/chaveiro-agent.service`
  (`$XDG_CONFIG_HOME` when set). It starts with `default.target`, so it runs on a desktop,
  under a plain window manager, in WSL and on a machine you only reach over SSH. The agent
  then is older than the graphical session; it finds the display when a dialog is due.
- **Windows:** the value `chaveiro-agent` under
  `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run`. No administrator
  rights are needed.

### Exit status

| Status | Meaning |
| --- | --- |
| 0 | Done. |
| 1 | The agent answered with an error, or the answer could not be printed. |
| 2 | The command line was not understood. |
| 3 | The agent is not running. |

## The audit log

Every signature, refusal, lock and unlock is one JSON line in `audit.jsonl`
([where](configuration.md#locations)). Entries carry names, fingerprints and hosts, never a
secret. The file is rotated at 10 MiB; four files and 90 days are kept. The agent does not
start when it cannot write the log.

```json
{"time":"2026-12-07T21:02:17.131Z","action":"sign","outcome":"allowed","subject":"infra","subject_id":"SHA256:ZanicJayWZmrKTySGA+rZVt8YOuq4TJc4IYi2SW99sc","purpose":"login deploy","host":"web1.example.com","origin":"local","approval":"passphrase","process":{"pid":79510,"name":"ssh","executable":"/usr/bin/ssh","ancestors":["git","bash"]}}
```

| Field | Values |
| --- | --- |
| `action` | `sign`, `unlock`, `lock`, `login`, `logout`, `reveal`, `mutate` (an `ssh-add` that tried to change the agent; always refused) |
| `outcome` | `allowed`, `denied` (you said no or did not answer), `refused` (a rule said no before you were asked), `failed` |
| `reason` | Why, for anything but a plain success: `origin-not-allowed`, `user-denied`, `timeout`, `wrong-secret`, `sha1-refused`, `agent-is-read-only`, ... |
| `approval` | `none`, `confirm`, `passphrase`, `master-password`, `master-password+code` (a login with a second step), `burst` |
