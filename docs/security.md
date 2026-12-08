# Security

chaveiro keeps the other programs running as you from using your keys without you noticing.
It does not defend a machine that is already compromised at a higher privilege.

## What it protects against

- A script, a dependency or a coding agent that finds `SSH_AUTH_SOCK` and signs with it.
  Every signature passes the key's gate, and the dialog names the program that asked.
- Root on a remote host using your forwarded agent while you are connected. A key signs for
  a forwarded request only when its `origins` name that host, and then through the same gate.
- A key left open for days: retention has a ceiling, and screen lock, suspend and logout can
  lock it again.
- A private key readable on disk without a passphrase. Such a file is refused unless its
  entry says `allow_unencrypted = true`.
- A leaked vault reaching a device-only key: a file key has its own passphrase and never
  leaves the device.
- A vault left open: it locks after going unused, and on the session events you name.
- A vault server that lies about key derivation to get a password hash that is cheap to
  guess: a login with weaker settings than this device knows is refused before anything is
  sent.

## What it does not protect against

- Root, or a compromised kernel, on your machine.
- A keylogger in your session. On X11 any program of yours can read the keyboard and click;
  Wayland and Windows make that harder, not impossible.
- Someone who is allowed to read the agent's memory.
- A click given without reading. A confirmation is worth less than a passphrase: use
  `gate = "passphrase"` for the keys that matter most.

## How requests are judged

1. `ssh` asks for the identities and gets every public key, locked or not.
2. `ssh` asks for a signature. The agent works out where the request came from and refuses
   it when the key's `origins` do not allow that.
3. An unlocked key with `gate = "none"` signs. Anything else opens the dialog.
4. The decision goes to the audit log, whatever it was.

The agent parses what it is asked to sign. A login is shown with its user and host; a
signature made by `ssh-keygen -Y sign` with its namespace. Data it does not recognize is
shown as such, with a warning.

Refused always:

- RSA signatures with SHA-1 (`ssh-rsa`).
- SSH certificates.
- Changing the agent through the protocol: `ssh-add`, `ssh-add -d`, `ssh-add -x`. Keys come
  from the configuration only.
- A fourth passphrase attempt in one dialog.

## The agent process

- The sockets live in a directory only you can enter and are created for you alone. On
  Windows the pipes admit your account only and reject remote clients.
- The agent identifies the program on the other end from the kernel (`SO_PEERCRED` and a
  pidfd on Linux, the pipe's client process on Windows) and guards against a recycled
  process id.
- Decrypted keys and passphrases sit in memory that is pinned out of swap and wiped when
  released.
- On Linux the agent cannot be dumped or traced by your other programs
  (`PR_SET_DUMPABLE`), and its core size is zero. On Windows its process and threads carry
  an access list that keeps your other programs from reading its memory, and it is left out
  of crash reports. These slow a same-user attacker down; they do not stop one with
  administrator rights.
- The dialog is a separate program that lives for one question. A UI toolkit cannot promise
  to wipe the text you typed, so the process ending is what clears it.
- At most 128 connections are served at once, and a request whose client hangs up closes its
  dialog.

## WSL

A request that comes through the [WSL relay](wsl.md) has the origin `wsl`. It is weaker
than `local`, which is why no key allows it unless its `origins` say so:

- Any Windows program running as you can start programs inside WSL, and can open the
  agent's WSL pipe itself. The pipe admits your account only, like the agent's own, but
  it cannot tell the relay from another program of yours.
- The program named in the dialog for a WSL request, its parents and the distribution are
  what the listener inside WSL reports. The agent cannot check them against the kernel,
  as it does for a local process. They are shown and recorded as reported, they scope
  "allow this process", and they never allow a request by themselves: the key's gate
  still applies.
- The agent bounds what the listener reports and strips control and direction characters
  from it, so a name cannot break or disguise the dialog's lines.
- Inside WSL, the listener's socket sits in a directory only you can enter, as the Linux
  agent's does. Root in the distribution can reach it.

Hanging up still works across the relay: when the program inside WSL gives up while the
dialog is open, the relay drops its connection to the agent and the dialog closes.

## The vault

- The master password is typed in the dialog and goes to the agent only. No command sees
  it and it never crosses the control channel. The agent uses it to derive keys and wipes
  it; the server gets a hash of it, as the Bitwarden protocol defines.
- The copy of the vault on the device is the server's answer as received, still encrypted
  with the account's keys. Beside it sits an index in cleartext, so a locked vault can
  list its SSH keys: the account's email and server, and the name, public key and
  fingerprint of each SSH key item. Anyone who can read your profile can read those names.
- Nothing vouches for that index while the vault is locked, so it decides nothing. Until
  the unlock a vault key is treated with the cautious default: local requests only, and
  the master password before it signs. The unlock shows the policy the item really
  carries.
- A private key of the vault is decrypted in the agent's memory when it is first used and
  dropped when the vault locks. It is never written to disk outside the encrypted copy.
- The session tokens are kept by Credential Manager on Windows, and in files only you can
  read on Linux. They let the agent sync; they do not open the vault, which takes the
  master password every time.
- A sync is checked against the account's own keys before it replaces the copy on the
  device, and an answer for another account is refused.
- A field of an item leaves the agent through `chaveiro vault get` only, one at a time, as
  `cli_gate` allows: one click by default, the master password if you ask for it. A list
  of the items carries no secret. Each read is in the audit log, without its value.
- The private key of an SSH key item never leaves the agent: reading it would go around
  the gate of the key.
- The vault is read only: chaveiro changes nothing on the server.

## Dependencies

No OpenSSL and no async runtime. Cryptography comes from the RustCrypto crates, TLS from
rustls. `cargo deny` checks every dependency for advisories and licences on each change, and
`unsafe` is confined to the modules that call the operating system.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting on this repository instead of a public
issue.
