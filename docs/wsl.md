# WSL

`ssh`, `git` and `ssh-keygen` inside WSL 2 can use the agent running on Windows, with the
same dialog and audit log. Nothing inside WSL holds a key.

## What runs where

| Where | Program | Does |
| --- | --- | --- |
| Windows | `chaveiro-agent.exe` | Holds the keys. Besides its own pipe, it listens on `\\.\pipe\chaveiro-<user>-wsl` for requests from WSL. |
| Windows | `chaveiro-wsl.exe` | The relay. It carries requests from the listener to that pipe. |
| WSL | `chaveiro-wsl` | The listener. It owns a socket for `ssh` and starts the relay. |

The relay and the listener are the same program, built for Windows and for Linux. The
listener starts one relay through WSL interop and keeps it for every connection, since
starting a Windows program from WSL takes tens of milliseconds. It starts the relay as soon
as it starts, so the first `ssh` does not wait, and starts a new one if that relay ends.

The agent sees the relay on its pipe, not the program that asked. The listener reads the
real client from its socket (process, executable, parents) and sends that ahead of the
first request, with the name of the distribution. The dialog then reads `From: WSL ·
Ubuntu` and names the program, and the audit log records the origin as `wsl:Ubuntu`.

## Set it up

Build both sides, on Windows and inside the distribution:

```sh
cargo build --release -p chaveiro-agent -p chaveiro-wsl   # on Windows
cargo build --release -p chaveiro-wsl                     # inside WSL
```

Copy `chaveiro-wsl.exe` next to `chaveiro-agent.exe`, and the Linux `chaveiro-wsl`
somewhere on your `PATH` inside WSL, such as `~/.local/bin`.

Allow WSL for each key that should sign there. It is not in the default `origins`:

```toml
[keys.git]
path = "~/.ssh/id_ed25519_git"
origins = ["local", "wsl"]
```

Start the listener, naming the relay by its path inside WSL:

```sh
chaveiro-wsl --relay /mnt/c/Users/you/chaveiro/chaveiro-wsl.exe
```

`CHAVEIRO_WSL_RELAY` does the same as `--relay`. The listener takes the socket the Linux
agent would use, `$XDG_RUNTIME_DIR/chaveiro/agent.sock`; `--socket <path>` picks another.
`--pipe-prefix <name>` reaches an agent started with `CHAVEIRO_PIPE_PREFIX`: Windows
variables do not cross into WSL, so the listener passes it to the relay.

Point `ssh` at the socket, in `~/.ssh/config`:

```
Host *
    IdentityAgent /run/user/1000/chaveiro/agent.sock
```

or for every program of the shell, in `~/.bashrc`:

```sh
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/chaveiro/agent.sock"
```

`ssh-add -l` lists the agent's keys.

## Start it with the distribution

With systemd enabled in the distribution, a user unit starts the listener. Starting a
Windows program from a systemd unit needs WSL 2.5.7 or later (`wsl.exe --version`).

`~/.config/systemd/user/chaveiro-wsl.service`:

```ini
[Unit]
Description=chaveiro WSL relay

[Service]
ExecStart=%h/.local/bin/chaveiro-wsl --relay /mnt/c/Users/you/chaveiro/chaveiro-wsl.exe
# The user manager does not get WSL's variables: name the distribution for the dialog.
Environment=WSL_DISTRO_NAME=Ubuntu
Restart=on-failure

[Install]
WantedBy=default.target
```

```sh
systemctl --user daemon-reload
systemctl --user enable --now chaveiro-wsl.service
journalctl --user -u chaveiro-wsl     # what the listener and the relay report
```

Without `WSL_DISTRO_NAME` the dialog says `WSL` without a name and the audit log records
`wsl`. A listener started from a shell, rather than by systemd, works only while that
terminal's `wsl.exe` session stays open: when it ends, the relay exits and every relay the
listener starts after that exits at once.

## When something is off

- The agent on Windows is not running: `ssh` says the agent refused or failed, and the
  listener logs why, once, until a request gets through again. Once the agent is back, the
  next request works; nothing inside WSL needs a restart.
- The relay ends, at a Windows logoff for instance: the connections it carried fail, and
  the next one starts a new relay.
- `chaveiro-wsl` exits with status 3 when something already listens on its socket: another
  listener, or a Linux `chaveiro-agent` in the same distribution. Give one of them another
  socket.
- A request from WSL to a key whose `origins` do not list `wsl` is refused without a
  dialog, and the audit log says `origin-not-allowed`.

Other relays that reach the agent's WSL pipe, such as `npiperelay` behind `socat`, keep
working. They send no hello, so the dialog cannot name the program that asked.

What the `wsl` origin is worth is in [Security](security.md#wsl).
