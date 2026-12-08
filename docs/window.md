# The password manager window

`chaveiro-gui` shows the items of your vault and the SSH keys the agent serves. It is a
client of the running `chaveiro-agent`, like the `chaveiro` command: it asks the agent for
what it shows, and the agent decides what to release. The master password is never typed in
this window; logging in and unlocking open the agent's own [dialog](approval-dialog.md).

```sh
chaveiro gui
```

`chaveiro gui` asks the agent to open its window, or to bring it forward if it is open. The
agent starts `chaveiro-gui` from the directory it runs from, and treats that one process as
its own: a field behind `cli_gate = "confirm"` shows in it without the dialog, because the
click in the window is the confirmation. [Security](security.md#the-agents-window) says why
that holds and where it stops. Starting `chaveiro-gui` by hand gives an ordinary client,
which gets the dialog like the `chaveiro` command. When the agent stops, the window it
started takes any secret it copied off the clipboard and closes; a window started by hand
stays and waits for the agent.

## What it shows

A sidebar holds the two sections and, at its foot, how things are: whether the agent runs,
whether the vault is unlocked and when it last synced, and a **problems** line when the
agent reports something not working (a sync that failed, a key file it cannot read, no way
to show its dialog). Clicking that line lists them.

**Vault.** Depending on the vault, one of:

- a **Log in** button. With an `email` under `[vault]` in the configuration the agent uses
  it; without one, the window asks for it first. The password goes in the agent's dialog.
- an **Unlock** button, for a vault that is logged in and locked.
- the items, beside the selected item's fields.

Favorites come first, marked with a star, then the rest by name. The list searches as you
type, in the window: names, user names and websites, in any case, every word anywhere.
Names that start with what you typed come first; the rest keep the list's order. Nothing is
sent to the agent per keystroke. A vault with folders gets a folder choice beside the
search, which narrows the list and the search to one folder, or to the items in none.

The fields of an item are those the command line names (see
[`chaveiro vault get`](command-line.md)): user name, password, one-time code, website and
notes for a login, number and code for a card, and so on. User names and websites come with
the list and show at once. Every other field shows as dots until you ask for it. A field the
item holds nothing in says "Not set" and has no buttons: the agent lists which fields hold a
value, never the values. An agent too old to list them leaves every field its buttons, and
says "Not set" when asked.

**SSH keys.** Every key the agent serves: its name, type and fingerprint, whether it lives in
a key file or the vault, whether it is unlocked and for how long, what each use requires,
and where requests may come from. Each key has buttons to copy its public key or
fingerprint, and to lock it; **Lock all** locks every key. A locked key file that its policy
keeps unlocked for a while has an **Unlock** button: the agent asks for its passphrase in its
dialog, the window waits without a timeout of its own, and the card then shows how long the
key stays unlocked. A key whose gate asks for its secret at every use, one whose `max_retain`
is `never`, a file without a passphrase (`allow_unencrypted`, nothing to unlock), and a
vault key (which unlocks with the vault) have none.

## Showing and copying a field

**Show** and **Copy** ask the agent for that one field. Whether that opens a dialog is the
agent's policy (`cli_gate` under `[vault]`): with the default, each field takes one click in
the dialog. The window stays usable meanwhile; after a moment the field says what it waits
for, a click or the master password in the dialog, as `cli_gate` has it. In the window the
agent started, a field behind `"confirm"` waits for no dialog and says so. A refusal or a
dialog that timed out is said on the field's row.

A shown value hides again:

- after 20 seconds;
- when the window loses the keyboard;
- when you select another item, and when the vault locks.

A one-time code shows the seconds it has left. When the agent releases codes to the window
without a dialog (`cli_gate = "none"`, or `"confirm"` in the window the agent started), the
next code is fetched by itself when this one expires, for five minutes and only while the
window has the keyboard. Such a fetch tells the agent not to open its dialog: if one would be
needed after all, for a vault locked meanwhile, the code just goes. A code that needs a click
is asked for again only when you ask. Listing the items is a background fetch of the same
kind.

## The clipboard

A copied password, code or other secret is taken off the clipboard after `clipboard_clear`
under `[vault]` (30 seconds unless the configuration says otherwise), unless something else
was copied since. The window shows a quiet countdown, "Copied password ·
clears in 27 s". Closing the window does not cut that short: the window goes, and the
process stays until the clipboard is clean. User names, websites, public keys and
fingerprints are not secrets and stay.

- **Windows.** A secret is copied with the formats that keep it out of clipboard history
  (`Win+V`), out of cloud clipboard sync, and out of clipboard monitors that honour
  `ExcludeClipboardContentFromMonitorProcessing`. Whether the clipboard still holds the
  copy is told by the system's clipboard sequence number.
- **Linux.** The window copies through X11; under Wayland it goes through XWayland, which
  GNOME and KDE run by default. A secret carries the hint KDE's clipboard history
  (Klipper) honours, `x-kde-passwordManagerHint`; other clipboard managers may keep it. On
  X11 a selection lives in the program that owns it: when the window's process ends, a
  clipboard manager, if there is one, takes a copy, and without one the content goes with
  the process. Whether the clipboard still holds the copy is told by comparing a keyed
  hash of its text.
- **WSL.** Under WSLg the window runs and copies, and WSLg mirrors the copy to the Windows
  clipboard at once. It drops the hints above and marks the copy as fit for clipboard
  history and cloud sync, so a secret can land in `Win+V` history. Clearing reaches
  Windows: the window puts an empty text on the clipboard, which WSLg mirrors too. Giving
  the clipboard up instead, the usual X11 way, would not do: WSLg would offer the Windows
  copy of the secret again. After clearing, the window checks that the secret is gone and
  says so if it is not. The Windows copy outlives the window's process, so a process that
  is killed before the 30 seconds are up leaves the secret on the Windows clipboard. With
  the agent on Windows and the [WSL relay](wsl.md), use the Windows build of the window.

## Keyboard

| Keys | What they do |
| --- | --- |
| Typing, `Ctrl+F` | Search the vault |
| `↑` `↓`, `Page Up` `Page Down` | Move in the list |
| `Enter` | Go to the selected item's fields |
| `↑` `↓` in the fields | Move between fields |
| `Enter` / `Space` on a field | Copy it / show or hide it |
| `Esc` | Back to the search; clear it |
| `Ctrl+U`, `Ctrl+P`, `Ctrl+T` | Copy the user name, password, one-time code |
| `Ctrl+R` | Sync |
| `Ctrl+L` | Lock the vault |
| `Ctrl+1`, `Ctrl+2` | Vault, SSH keys |
| `↑` `↓` in SSH keys | Move between keys |
| `Enter` / `Shift+Enter` on a key | Copy its public key / fingerprint |
| `Space` on a key | Unlock it |
| `Delete` on a key | Lock it |
| `Ctrl+Shift+L` | Lock every key |

## When the agent is not running

The window says so, how to start it, and where it looked. It keeps asking every few seconds
(every 15 seconds while it does not have the keyboard) and picks up as soon as the agent
answers. Nothing the window does waits on the agent: every request runs off the window's
thread.

While the agent runs, the window does not ask on a timer. It holds a subscription to the
agent's events, and the agent says when the vault, a key or its configuration changed; the
window reads again only what changed. With the keyboard it also reads the status once a
minute, to keep "synced 5 minutes ago" and the keys' remaining time current. An agent older
than events gets asked every 3 seconds, or every 15 without the keyboard.

## Trying it without an agent

`chaveiro-gui --fixture <dir>` runs the window on canned data instead of the agent. The
fixtures in [`crates/chaveiro-gui/fixtures`](../crates/chaveiro-gui/fixtures) cover each
state:

| Fixture | What it shows |
| --- | --- |
| `vault` | An unlocked vault of 42 items of every kind, in folders, and six SSH keys |
| `locked`, `logged-out` | The vault locked; no account on the device and no email configured |
| `sync-problem` | A sync that fails, and a key file the agent cannot read |
| `absent` | No agent |
| `old-agent` | An agent older than events, which the window polls |
| `no-vault` | An agent without a vault or keys, and without a way to show its dialog |
| `large` | 5,000 items |

The fixture plays the agent's part, dialogs included: an unlock or a field behind a
confirmation takes a moment, as a click in the dialog would. `--scheme light|dark` overrides
the system's color scheme.
