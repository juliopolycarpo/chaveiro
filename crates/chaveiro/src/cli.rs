// SPDX-License-Identifier: GPL-3.0-or-later

//! The command line: what the user typed, as a [`Command`].

use std::ffi::OsString;

use chaveiro_core::policy::Retention;
use lexopt::prelude::*;

/// The usage text.
pub const USAGE: &str = "\
chaveiro: talk to the chaveiro agent

Usage: chaveiro <command> [options]

Commands:
  status              How the agent is doing: endpoints, keys, problems
  ssh keys            The SSH keys with their state and policy
  ssh lock [<key>]    Lock one SSH key, or all of them
  ssh unlock <key>    Unlock an SSH key now and keep it as its policy allows; the
                      agent asks for the passphrase
  ssh setup           How to point ssh at the agent
  vault               How the vault is doing: account, state, keys
  vault unlock        Unlock the vault; the agent asks for the master password
  vault lock          Lock the vault and every key it holds
  vault sync          Bring the vault from the server now
  vault list [<search>]
                      The items of the vault, without their secrets
  vault get <item> [<field>]
                      Print one field of an item: password unless named
  vault login [<email>]
                      Log in on this device; the agent asks for the master password
  vault login --api-key
                      Log in with the account's personal API key, typed here or given
                      as two lines on standard input; no second step is asked, the
                      master password still is
  vault logout        Remove the account, its session and API key from this device
  gui                 Open the agent's password manager window, or bring it forward
  log              The latest entries of the audit log
  reload              Read the configuration and the keys again
  stop                Lock every key and stop the agent
  stop --force        The same, and end the agent's process if it does not answer
                      within 5s, or is still running 10s after it said it stops
  autostart           Whether the agent starts at login
  autostart enable    Start the agent at login, and now
  autostart disable   Stop starting it at login (a running agent keeps running)

The agent asks in its dialog. With no graphical session it asks in this terminal
instead, for a passphrase, the master password or a login code.

Options:
      --json          Print machine-readable JSON (status, ssh keys, vault, vault list,
                      vault get, log)
      --public        Print the public keys as authorized_keys lines (ssh keys)
  -n, --lines <n>     How many log entries to show (log; default 20)
      --for <time>    Keep the key unlocked this long at most: 15m, 8h, session
                      (ssh unlock; default: as its policy says)
      --accept-kdf-change
                      Log in although the server offers weaker key derivation
                      settings than this device knows (vault login)
      --api-key       Log in with a personal API key instead of the email (vault login)
      --force         End the agent's process if it does not stop when asked (stop)
  -V, --version      Print the version
  -h, --help          Print this help
";

/// How many log entries `chaveiro log` shows unless told otherwise.
pub const DEFAULT_LOG_LINES: u32 = 20;

/// The field `chaveiro vault get` prints unless told otherwise.
pub const DEFAULT_VAULT_FIELD: &str = "password";

/// What the user asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Print the usage text.
    Help,
    /// Print the version.
    Version,
    /// `chaveiro status`.
    Status {
        /// Print JSON.
        json: bool,
    },
    /// `chaveiro ssh keys`.
    SshKeys {
        /// How to print the keys.
        format: KeysFormat,
    },
    /// `chaveiro ssh lock [<key>]`.
    SshLock {
        /// The key to lock. `None` locks all.
        key: Option<String>,
    },
    /// `chaveiro ssh unlock <key> [--for <time>]`.
    SshUnlock {
        /// The key to unlock.
        key: String,
        /// How long to keep it at most, as the configuration writes it. `None` keeps it
        /// as its policy says.
        keep_for: Option<String>,
    },
    /// `chaveiro ssh setup`.
    SshSetup,
    /// `chaveiro vault`.
    VaultStatus {
        /// Print JSON.
        json: bool,
    },
    /// `chaveiro vault unlock`.
    VaultUnlock,
    /// `chaveiro vault lock`.
    VaultLock,
    /// `chaveiro vault login [<email>]`.
    VaultLogin {
        /// The account. `None` leaves the choice to the agent.
        email: Option<String>,
        /// Go on past changed key derivation settings.
        accept_kdf_change: bool,
    },
    /// `chaveiro vault login --api-key`. The key is read when the command runs, never
    /// from the arguments.
    VaultLoginApiKey {
        /// Go on past changed key derivation settings.
        accept_kdf_change: bool,
    },
    /// `chaveiro vault logout`.
    VaultLogout,
    /// `chaveiro vault sync`.
    VaultSync,
    /// `chaveiro vault list [<search>]`.
    VaultList {
        /// Text the name, the subtitle or a URI has to contain.
        search: Option<String>,
        /// Print JSON.
        json: bool,
    },
    /// `chaveiro vault get <item> [<field>]`.
    VaultGet {
        /// The item's id or name.
        item: String,
        /// The field to print.
        field: String,
        /// Print JSON: the value with the item and, for a TOTP code, how long it lasts.
        json: bool,
    },
    /// `chaveiro gui`.
    Gui,
    /// `chaveiro log`.
    Log {
        /// How many entries.
        lines: u32,
        /// Print JSON Lines.
        json: bool,
    },
    /// `chaveiro reload`.
    Reload,
    /// `chaveiro stop`.
    Stop,
    /// `chaveiro stop --force`.
    ForceStop,
    /// `chaveiro autostart [enable | disable]`.
    Autostart(AutostartAction),
}

/// What `chaveiro autostart` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutostartAction {
    /// Say whether the agent starts at login.
    Status,
    /// Start the agent at login, and now.
    Enable,
    /// Stop starting the agent at login.
    Disable,
}

/// How `chaveiro ssh keys` prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeysFormat {
    /// A table for people.
    Table,
    /// JSON.
    Json,
    /// `authorized_keys` lines.
    Public,
}

/// Every command, for the error that answers an unknown one.
const COMMANDS: &str = "status | ssh keys | ssh lock [<key>] | ssh unlock <key> | ssh setup | \
                        vault [unlock | lock | sync | list [<search>] | get <item> [<field>] | \
                        login [<email>] | logout] | gui | log | reload | stop | \
                        autostart [enable | disable]";

fn option_misplaced(option: &str, belongs_to: &str, words: &[String]) -> String {
    format!("({option}): expected it with {belongs_to} | received: it with \"{}\"", words.join(" "))
}

/// Parses the arguments after the program name.
///
/// # Errors
///
/// A message naming the argument that was not understood and what was expected.
pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let mut parser = lexopt::Parser::from_args(arguments);
    let mut words: Vec<String> = Vec::new();
    let (mut json, mut public, mut accept_kdf_change, mut api_key) = (false, false, false, false);
    let mut force = false;
    let mut lines: Option<u32> = None;
    let mut keep_for: Option<String> = None;

    while let Some(argument) = parser.next().map_err(|error| error.to_string())? {
        match argument {
            Short('h') | Long("help") => return Ok(Command::Help),
            Short('V') | Long("version") => return Ok(Command::Version),
            Long("json") => json = true,
            Long("public") => public = true,
            Long("accept-kdf-change") => accept_kdf_change = true,
            Long("api-key") => api_key = true,
            Long("force") => force = true,
            Short('n') | Long("lines") => {
                let value = parser.value().map_err(|_| {
                    "(--lines): expected a number after it | received: nothing".to_owned()
                })?;
                let text = value.to_string_lossy();
                lines = Some(text.parse().ok().filter(|lines| *lines > 0).ok_or_else(|| {
                    format!("(--lines): expected a number from 1 up | received: {text:?}")
                })?);
            }
            Long("for") => {
                let value = parser.value().map_err(|_| {
                    "(--for): expected a time after it | received: nothing".to_owned()
                })?;
                keep_for = Some(keep_for_time(&value.to_string_lossy())?);
            }
            Value(word) => words.push(word.to_string_lossy().into_owned()),
            Short(_) | Long(_) => {
                return Err(format!(
                    "(option): expected --json | --public | --lines <n> | --for <time> | --accept-kdf-change | --api-key | --force | --version | --help | received: {}",
                    argument.unexpected()
                ));
            }
        }
    }

    let words_borrowed: Vec<&str> = words.iter().map(String::as_str).collect();
    let command = match words_borrowed.as_slice() {
        [] | ["help"] => Command::Help,
        ["status"] => Command::Status { json },
        // `ssh status` is the name the key list had in early notes; both work.
        ["ssh"] | ["ssh", "keys" | "status"] => Command::SshKeys {
            format: match (json, public) {
                (true, true) => {
                    return Err("(--json, --public): expected one output format | received: both"
                        .to_owned());
                }
                (true, false) => KeysFormat::Json,
                (false, true) => KeysFormat::Public,
                (false, false) => KeysFormat::Table,
            },
        },
        ["ssh", "lock"] => Command::SshLock { key: None },
        ["ssh", "lock", key] => Command::SshLock { key: Some((*key).to_owned()) },
        ["ssh", "unlock", key] => {
            Command::SshUnlock { key: (*key).to_owned(), keep_for: keep_for.clone() }
        }
        ["ssh", "setup"] => Command::SshSetup,
        ["vault"] | ["vault", "status"] => Command::VaultStatus { json },
        ["vault", "unlock"] => Command::VaultUnlock,
        ["vault", "lock"] => Command::VaultLock,
        ["vault", "login"] if api_key => Command::VaultLoginApiKey { accept_kdf_change },
        ["vault", "login"] => Command::VaultLogin { email: None, accept_kdf_change },
        // The key names the account; an email beside it could only disagree.
        ["vault", "login", _] if api_key => {
            return Err("(vault login --api-key): expected no email, the key names the account | \
                 received: an email"
                .to_owned());
        }
        ["vault", "login", email] => {
            Command::VaultLogin { email: Some((*email).to_owned()), accept_kdf_change }
        }
        ["vault", "logout"] => Command::VaultLogout,
        ["vault", "sync"] => Command::VaultSync,
        ["vault", "list"] => Command::VaultList { search: None, json },
        ["vault", "list", search] => {
            Command::VaultList { search: Some((*search).to_owned()), json }
        }
        ["vault", "get", item] => Command::VaultGet {
            item: (*item).to_owned(),
            field: DEFAULT_VAULT_FIELD.to_owned(),
            json,
        },
        ["vault", "get", item, field] => {
            Command::VaultGet { item: (*item).to_owned(), field: (*field).to_owned(), json }
        }
        ["gui"] => Command::Gui,
        ["log"] => Command::Log { lines: lines.unwrap_or(DEFAULT_LOG_LINES), json },
        ["reload"] => Command::Reload,
        ["stop"] if force => Command::ForceStop,
        ["stop"] => Command::Stop,
        ["autostart"] => Command::Autostart(AutostartAction::Status),
        ["autostart", "enable"] => Command::Autostart(AutostartAction::Enable),
        ["autostart", "disable"] => Command::Autostart(AutostartAction::Disable),
        _ => {
            return Err(format!(
                "(command): expected {COMMANDS} | received: \"{}\"",
                words.join(" ")
            ));
        }
    };

    // An option that the command ignores is a mistake worth saying, not swallowing.
    let takes_json = matches!(
        command,
        Command::Status { .. }
            | Command::SshKeys { .. }
            | Command::VaultStatus { .. }
            | Command::VaultList { .. }
            | Command::VaultGet { .. }
            | Command::Log { .. }
    );
    if json && !takes_json {
        return Err(option_misplaced(
            "--json",
            "status, ssh keys, vault, vault list, vault get or log",
            &words,
        ));
    }
    if public && !matches!(command, Command::SshKeys { .. }) {
        return Err(option_misplaced("--public", "ssh keys", &words));
    }
    if lines.is_some() && !matches!(command, Command::Log { .. }) {
        return Err(option_misplaced("--lines", "log", &words));
    }
    if accept_kdf_change
        && !matches!(command, Command::VaultLogin { .. } | Command::VaultLoginApiKey { .. })
    {
        return Err(option_misplaced("--accept-kdf-change", "vault login", &words));
    }
    if api_key && !matches!(command, Command::VaultLoginApiKey { .. }) {
        return Err(option_misplaced("--api-key", "vault login", &words));
    }
    if keep_for.is_some() && !matches!(command, Command::SshUnlock { .. }) {
        return Err(option_misplaced("--for", "ssh unlock", &words));
    }
    if force && command != Command::ForceStop {
        return Err(option_misplaced("--force", "stop", &words));
    }
    Ok(command)
}

/// The `--for` of `ssh unlock`, checked here so a typo is a usage error: a retention of
/// the configuration, except `never`, which would unlock nothing.
fn keep_for_time(text: &str) -> Result<String, String> {
    match text.parse::<Retention>() {
        Ok(Retention::Never) | Err(_) => Err(format!(
            "(--for): expected a time such as 15m or 8h, or session | received: {text:?}"
        )),
        Ok(retention) => Ok(retention.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(arguments: &[&str]) -> Result<Command, String> {
        parse(arguments.iter().map(OsString::from))
    }

    #[test]
    fn every_command_is_recognized() {
        let get = |item: &str, field: &str, json| Command::VaultGet {
            item: item.into(),
            field: field.into(),
            json,
        };
        let unlock = |keep_for: Option<&str>| Command::SshUnlock {
            key: "work".into(),
            keep_for: keep_for.map(str::to_owned),
        };
        let cases: [(&[&str], Command); 37] = [
            (&["stop", "--force"], Command::ForceStop),
            (&["--force", "stop"], Command::ForceStop),
            (&["ssh", "unlock", "work"], unlock(None)),
            (&["ssh", "unlock", "work", "--for", "1h"], unlock(Some("1h"))),
            (&["--for=90m", "ssh", "unlock", "work"], unlock(Some("1h30m"))),
            (&["ssh", "unlock", "work", "--for", "logout"], unlock(Some("session"))),
            (&["vault", "list"], Command::VaultList { search: None, json: false }),
            (
                &["vault", "list", "git hub", "--json"],
                Command::VaultList { search: Some("git hub".into()), json: true },
            ),
            (&["vault", "get", "GitHub"], get("GitHub", DEFAULT_VAULT_FIELD, false)),
            (&["vault", "get", "GitHub", "totp"], get("GitHub", "totp", false)),
            (&["--json", "vault", "get", "GitHub", "totp"], get("GitHub", "totp", true)),
            (&["vault", "get", "Bank", "PIN code"], get("Bank", "PIN code", false)),
            (&["vault", "login"], Command::VaultLogin { email: None, accept_kdf_change: false }),
            (
                &["vault", "login", "ana@example.com", "--accept-kdf-change"],
                Command::VaultLogin {
                    email: Some("ana@example.com".into()),
                    accept_kdf_change: true,
                },
            ),
            (&["vault", "logout"], Command::VaultLogout),
            (&["vault", "sync"], Command::VaultSync),
            (&["vault"], Command::VaultStatus { json: false }),
            (&["vault", "status"], Command::VaultStatus { json: false }),
            (&["vault", "unlock"], Command::VaultUnlock),
            (&["vault", "lock"], Command::VaultLock),
            (&["autostart"], Command::Autostart(AutostartAction::Status)),
            (&["autostart", "enable"], Command::Autostart(AutostartAction::Enable)),
            (&["autostart", "disable"], Command::Autostart(AutostartAction::Disable)),
            (&[], Command::Help),
            (&["help"], Command::Help),
            (&["status"], Command::Status { json: false }),
            (&["ssh"], Command::SshKeys { format: KeysFormat::Table }),
            (&["ssh", "keys"], Command::SshKeys { format: KeysFormat::Table }),
            (&["ssh", "status"], Command::SshKeys { format: KeysFormat::Table }),
            (&["ssh", "lock"], Command::SshLock { key: None }),
            (&["ssh", "lock", "work"], Command::SshLock { key: Some("work".into()) }),
            (&["ssh", "setup"], Command::SshSetup),
            (&["log"], Command::Log { lines: DEFAULT_LOG_LINES, json: false }),
            (&["reload"], Command::Reload),
            (&["stop"], Command::Stop),
            (&["gui"], Command::Gui),
            (&["--version"], Command::Version),
        ];
        for (arguments, expected) in cases {
            assert_eq!(parse_all(arguments), Ok(expected), "arguments {arguments:?}");
        }
    }

    #[test]
    fn an_api_key_login_takes_no_email_and_the_flag_belongs_to_vault_login() {
        assert_eq!(
            parse_all(&["vault", "login", "--api-key"]),
            Ok(Command::VaultLoginApiKey { accept_kdf_change: false })
        );
        assert_eq!(
            parse_all(&["--api-key", "--accept-kdf-change", "vault", "login"]),
            Ok(Command::VaultLoginApiKey { accept_kdf_change: true })
        );
        assert_eq!(
            parse_all(&["vault", "login", "ana@example.com", "--api-key"]).unwrap_err(),
            "(vault login --api-key): expected no email, the key names the account | received: \
             an email"
        );
        assert_eq!(
            parse_all(&["vault", "unlock", "--api-key"]).unwrap_err(),
            "(--api-key): expected it with vault login | received: it with \"vault unlock\""
        );
        // A key given as a value is not an option the parser knows how to take.
        assert!(parse_all(&["vault", "login", "--api-key=user.1"]).is_err());
    }

    #[test]
    fn options_are_accepted_before_and_after_the_command() {
        assert_eq!(parse_all(&["--json", "status"]), Ok(Command::Status { json: true }));
        assert_eq!(parse_all(&["status", "--json"]), Ok(Command::Status { json: true }));
        assert_eq!(
            parse_all(&["ssh", "keys", "--public"]),
            Ok(Command::SshKeys { format: KeysFormat::Public })
        );
        assert_eq!(
            parse_all(&["ssh", "--json", "keys"]),
            Ok(Command::SshKeys { format: KeysFormat::Json })
        );
        for spelling in [&["log", "-n", "5"][..], &["log", "-n5"], &["log", "--lines=5"]] {
            assert_eq!(parse_all(spelling), Ok(Command::Log { lines: 5, json: false }));
        }
        assert_eq!(parse_all(&["log", "--json"]), Ok(Command::Log { lines: 20, json: true }));
        assert_eq!(parse_all(&["vault", "--json"]), Ok(Command::VaultStatus { json: true }));
    }

    #[test]
    fn help_and_version_win_over_what_follows() {
        assert_eq!(parse_all(&["--help", "teleport"]), Ok(Command::Help));
        assert_eq!(parse_all(&["-h"]), Ok(Command::Help));
        assert_eq!(parse_all(&["-V"]), Ok(Command::Version));
    }

    #[test]
    fn unknown_command_names_the_known_ones() {
        assert_eq!(
            parse_all(&["ssh", "unlock"]).unwrap_err(),
            "(command): expected status | ssh keys | ssh lock [<key>] | ssh unlock <key> | ssh setup | vault [unlock | lock | sync | list [<search>] | get <item> [<field>] | login [<email>] | logout] | gui | log | reload | stop | autostart [enable | disable] | received: \"ssh unlock\""
        );
        assert!(parse_all(&["vault", "open"]).unwrap_err().contains("received: \"vault open\""));
        // An item is required, and one field at a time.
        assert!(parse_all(&["vault", "get"]).unwrap_err().contains("received: \"vault get\""));
        assert!(
            parse_all(&["vault", "get", "a", "b", "c"])
                .unwrap_err()
                .contains("received: \"vault get a b c\"")
        );
        assert!(
            parse_all(&["autostart", "now"]).unwrap_err().contains("received: \"autostart now\"")
        );
        assert!(
            parse_all(&["ssh", "lock", "a", "b"])
                .unwrap_err()
                .contains("received: \"ssh lock a b\"")
        );
    }

    #[test]
    fn unknown_option_and_bad_values_are_named() {
        let unknown = parse_all(&["status", "--verbose"]).unwrap_err();
        assert!(unknown.starts_with("(option): expected --json"), "received: {unknown}");
        assert!(unknown.contains("--verbose"), "received: {unknown}");
        assert_eq!(
            parse_all(&["log", "-n", "many"]).unwrap_err(),
            "(--lines): expected a number from 1 up | received: \"many\""
        );
        assert_eq!(
            parse_all(&["log", "-n", "0"]).unwrap_err(),
            "(--lines): expected a number from 1 up | received: \"0\""
        );
        assert_eq!(
            parse_all(&["log", "-n"]).unwrap_err(),
            "(--lines): expected a number after it | received: nothing"
        );
        for time in ["never", "0s", "soon", "-1h"] {
            assert_eq!(
                parse_all(&["ssh", "unlock", "work", "--for", time]).unwrap_err(),
                format!(
                    "(--for): expected a time such as 15m or 8h, or session | received: {time:?}"
                )
            );
        }
        assert_eq!(
            parse_all(&["ssh", "unlock", "work", "--for"]).unwrap_err(),
            "(--for): expected a time after it | received: nothing"
        );
    }

    #[test]
    fn option_on_a_command_that_ignores_it_is_refused() {
        assert_eq!(
            parse_all(&["stop", "--json"]).unwrap_err(),
            "(--json): expected it with status, ssh keys, vault, vault list, vault get or log | received: it with \"stop\""
        );
        assert_eq!(
            parse_all(&["vault", "unlock", "--json"]).unwrap_err(),
            "(--json): expected it with status, ssh keys, vault, vault list, vault get or log | received: it with \"vault unlock\""
        );
        assert_eq!(
            parse_all(&["status", "--public"]).unwrap_err(),
            "(--public): expected it with ssh keys | received: it with \"status\""
        );
        assert_eq!(
            parse_all(&["ssh", "lock", "-n", "3"]).unwrap_err(),
            "(--lines): expected it with log | received: it with \"ssh lock\""
        );
        assert_eq!(
            parse_all(&["vault", "unlock", "--accept-kdf-change"]).unwrap_err(),
            "(--accept-kdf-change): expected it with vault login | received: it with \"vault unlock\""
        );
        assert_eq!(
            parse_all(&["ssh", "keys", "--json", "--public"]).unwrap_err(),
            "(--json, --public): expected one output format | received: both"
        );
        assert_eq!(
            parse_all(&["vault", "unlock", "--for", "1h"]).unwrap_err(),
            "(--for): expected it with ssh unlock | received: it with \"vault unlock\""
        );
        assert_eq!(
            parse_all(&["ssh", "lock", "--force"]).unwrap_err(),
            "(--force): expected it with stop | received: it with \"ssh lock\""
        );
        // `stop` has no JSON output, forced or not.
        assert!(parse_all(&["stop", "--force", "--json"]).unwrap_err().starts_with("(--json)"));
    }

    #[test]
    fn usage_mentions_every_command_and_option() {
        for word in [
            "status",
            "ssh keys",
            "ssh lock",
            "ssh unlock <key>",
            "--for <time>",
            "ssh setup",
            "vault  ",
            "vault unlock",
            "vault lock",
            "vault sync",
            "vault list [<search>]",
            "vault get <item> [<field>]",
            "vault login [<email>]",
            "vault login --api-key",
            "vault logout",
            "--accept-kdf-change",
            "--api-key",
            "gui",
            "log",
            "reload",
            "stop",
            "stop --force",
            "--force",
            "autostart",
            "autostart enable",
            "autostart disable",
            "--json",
            "--public",
            "--lines",
            "--version",
            "--help",
        ] {
            assert!(USAGE.contains(word), "usage lacks {word}");
        }
    }
}
