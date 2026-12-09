# Installing

Each [release](https://github.com/juliopolycarpo/chaveiro/releases) has one archive per
system and processor, a `SHA256SUMS` file, and a build attestation for each archive. To
build from source instead, see [Development](../README.md#development).

| System | Archive |
| --- | --- |
| Windows, x86-64 | `chaveiro-<version>-x86_64-pc-windows-msvc.zip` |
| Windows, ARM64 | `chaveiro-<version>-aarch64-pc-windows-msvc.zip` |
| Linux, x86-64 | `chaveiro-<version>-x86_64-unknown-linux-gnu.tar.gz` |
| Linux, ARM64 | `chaveiro-<version>-aarch64-unknown-linux-gnu.tar.gz` |

There is no macOS archive yet. The code builds and its tests pass on macOS in CI, but it is
not packaged, bundled, signed or notarized, and start at login and locking on screen lock
are not implemented there. To try it, build from source with `cargo build --release` and run
`chaveiro-agent` yourself.

Each archive holds one directory with the five programs, `LICENSE`, `README.md` and
`THIRD-PARTY-LICENSES.txt`, the licences of the libraries built into them:

| Program | What it is |
| --- | --- |
| `chaveiro-agent` | The daemon: holds the keys and asks before it signs. |
| `chaveiro` | The command that talks to it. |
| `chaveiro-prompt` | The approval dialog. The agent starts it. |
| `chaveiro-gui` | The password manager [window](window.md). |
| `chaveiro-wsl` | The [WSL](wsl.md) relay on Windows, and its listener inside WSL. |

## Download and verify

With the [GitHub CLI](https://cli.github.com), for version 0.1.0 on Linux x86-64:

```sh
gh release download v0.1.0 --repo juliopolycarpo/chaveiro \
  --pattern 'chaveiro-0.1.0-x86_64-unknown-linux-gnu.tar.gz' --pattern SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify chaveiro-0.1.0-x86_64-unknown-linux-gnu.tar.gz \
  --repo juliopolycarpo/chaveiro --source-ref refs/tags/v0.1.0
```

On Windows, in PowerShell, compare the hash with the archive's line in `SHA256SUMS`:

```powershell
(Get-FileHash chaveiro-0.1.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash.ToLower()
gh attestation verify chaveiro-0.1.0-x86_64-pc-windows-msvc.zip `
  --repo juliopolycarpo/chaveiro --source-ref refs/tags/v0.1.0
```

The checksum shows the download is intact. The attestation shows the archive was built by
this repository's release workflow from that tag, on a GitHub-hosted runner.
`gh attestation verify` needs a GitHub login (`gh auth login`).

### Windows: SmartScreen

The programs are not code-signed. Windows marks files downloaded from the internet, and
SmartScreen may stop the first start of a marked program with "Windows protected your PC".
After the checks above, clear the mark on the archive before unpacking it, so the programs
do not inherit it:

```powershell
Unblock-File chaveiro-0.1.0-x86_64-pc-windows-msvc.zip
```

## Put the programs in place

Keep the five programs together in one directory: the agent starts the dialog and the
window from its own directory, and `chaveiro autostart` registers the agent found beside
`chaveiro`.

On Linux, `~/.local/bin` is on the `PATH` of most distributions:

```sh
tar -xzf chaveiro-0.1.0-x86_64-unknown-linux-gnu.tar.gz
install -m 0755 chaveiro-0.1.0-x86_64-unknown-linux-gnu/chaveiro* ~/.local/bin/
```

On Windows, a directory of your own such as `%LOCALAPPDATA%\Programs\chaveiro`, added to
your user `PATH`:

```powershell
Expand-Archive chaveiro-0.1.0-x86_64-pc-windows-msvc.zip -DestinationPath $env:TEMP\chaveiro
$dir = "$env:LOCALAPPDATA\Programs\chaveiro"
New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item $env:TEMP\chaveiro\chaveiro-0.1.0-x86_64-pc-windows-msvc\*.exe $dir
[Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'User') + ";$dir", 'User')
```

### Linux: system libraries

The programs need glibc 2.35 or later: Ubuntu 22.04, Debian 12, Fedora 36, RHEL 10 and
newer. `chaveiro`, `chaveiro-agent` and `chaveiro-wsl` need nothing else.

The dialog and the window link fontconfig and load the X11 or Wayland libraries when they
open. A desktop has them already. A machine with no graphical session does not need them:
the agent asks in the terminal there, as
[Without a graphical session](command-line.md#without-a-graphical-session) describes.

| Family | Packages |
| --- | --- |
| Debian, Ubuntu | `libfontconfig1 libx11-6 libx11-xcb1 libxcursor1 libxi6 libxkbcommon0 libxkbcommon-x11-0 libwayland-client0` |
| Fedora, RHEL | `fontconfig libX11 libX11-xcb libXcursor libXi libxkbcommon libxkbcommon-x11 libwayland-client` |
| Arch | `fontconfig libx11 libxcursor libxi libxkbcommon libxkbcommon-x11 wayland` |

## First run

Describe a key in the [configuration](configuration.md), then start the agent and point
`ssh` at it:

```sh
chaveiro-agent &
chaveiro ssh setup      # prints the lines for ~/.ssh/config
ssh-add -l              # the keys the agent serves
```

On Windows, run `chaveiro-agent` without the `&`: it opens no console window and returns
at once.

## Start at login

```sh
chaveiro autostart enable
```

It registers the agent beside `chaveiro`: a systemd user unit on Linux, a `Run` entry under
the current user on Windows. Run it again after moving the programs.
[Starting at login](command-line.md#starting-at-login) has the details.

For WSL, put the Linux `chaveiro-wsl` on the `PATH` inside the distribution and run
`chaveiro-wsl install` there; [WSL](wsl.md) describes the setup.

## Upgrade

Stop the agent, replace the programs in the same directory, and start it again:

```sh
chaveiro stop
# replace the files
chaveiro-agent &        # or log out and in, with autostart enabled
```

## Uninstall

While the agent runs:

```sh
chaveiro vault logout       # if you logged in: removes the session, API key and offline copy
chaveiro autostart disable
chaveiro stop
```

Inside WSL, `chaveiro-wsl uninstall`. Then delete the programs. The configuration, the audit
log and the vault cache stay until you delete them; their
[locations](configuration.md#locations) are:

| | Linux | Windows |
| --- | --- | --- |
| Configuration | `~/.config/chaveiro/` | `%APPDATA%\chaveiro\` |
| Audit log and vault cache | `~/.local/state/chaveiro/`, `~/.cache/chaveiro/` | `%LOCALAPPDATA%\chaveiro\` |
