// SPDX-License-Identifier: GPL-3.0-or-later

//! The command line: what the user typed, as a [`Command`].

use std::ffi::OsString;

use chaveiro_core::policy::Retention;
use chaveiro_proto::{
    PasswordRules, SecretText, SshKeyMaterial, VaultCustomField, VaultLogin, VaultLoginChanges,
    VaultNewSshKey, VaultSshKeyPolicy,
};
use lexopt::prelude::*;
use zeroize::Zeroizing;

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
  ssh new <name>      Make a new Ed25519 key in the vault, approved in the agent's
                      dialog, and serve it now. RSA and ECDSA keys are imported instead
  ssh import <file>   Save an OpenSSH private key file in the vault and serve it now.
                      An encrypted file is decrypted here, its passphrase typed without
                      echo; the vault keeps the key under its own encryption
  ssh setup           How to point ssh at the agent
  vault               How the vault is doing: account, state, keys
  vault unlock        Unlock the vault; the agent asks for the master password
  vault lock          Lock the vault and every key it holds
  vault sync          Bring the vault from the server now
  vault list [<search>]
                      The items of the vault, without their secrets
  vault get <item> [<field>]
                      Print one field of an item: password unless named
  vault add <name>    Save a new login; the agent asks you to approve it. The password
                      is typed here without echo, unless given by --password-stdin or
                      --generate
  vault edit <item>   Change the fields given and keep the rest; asks as vault add
  vault rm <item>     Move an item to the trash, from where the web vault restores it
  vault generate      Print a new random password; needs no agent
  vault login [<email>]
                      Log in on this device; the agent asks for the master password
  vault login --api-key
                      Log in with the account's personal API key, typed here or given
                      as two lines on standard input; no second step is asked, the
                      master password still is
  vault logout        Remove the account, its session and API key from this device
  gui                 Open the agent's password manager window, or bring it forward
  log                 The latest entries of the audit log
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
      --json          Print machine-readable JSON (status, ssh keys, ssh new, ssh import,
                      vault, vault list, vault get, vault add, vault edit, vault rm, log)
      --username <name>, --uri <uri>, --notes <text>
                      Fields of the login (vault add, vault edit). --uri repeats; in
                      an edit it replaces the list, and an empty value clears a field.
                      --notes also goes with ssh new and ssh import
      --totp[=<secret>]
                      The TOTP secret, base32 or an otpauth:// URI, typed here without
                      echo unless given (vault add, vault edit)
      --field <name=value>, --hidden-field <name[=value]>
                      A custom field, shown or hidden; repeats (vault add, vault edit).
                      A hidden field named alone is typed here without echo; in an
                      edit a field keeps its kind. Values given as options show in the
                      process list
      --remove-field <name>
                      Remove a custom field (vault edit)
      --name <name>   Rename the item (vault edit), or name the new key (ssh import;
                      default: the key's comment, else the file name)
      --favorite, --no-favorite
                      Mark the item as a favorite, or not (vault add, vault edit;
                      --favorite also ssh new, ssh import)
      --password      Type a new password (vault edit; vault add asks unless told
                      otherwise)
      --password-stdin
                      Read the password from the first line of standard input
                      (vault add, vault edit)
      --generate[=<rules>]
                      Make the password, to rules such as 32,no-symbols,avoid-ambiguous
                      (vault add, vault edit)
      --length <n>, --no-lowercase, --no-uppercase, --no-digits, --no-symbols,
      --avoid-ambiguous
                      Password rules (vault generate, --generate); by default 20
                      characters of all four classes
      --public        Print the public keys as authorized_keys lines (ssh keys)
      --type <type>   The type of a new key (ssh new; ed25519, the default and only one)
      --gate <gate>, --retain <time>, --max-retain <time>, --origins <list>,
      --relock-on <list>, --prompt <prompter>, --burst, --no-burst
                      The new key's policy, saved in its item as chaveiro.* fields and
                      read as the configuration reads them (ssh new, ssh import); a
                      list is comma-separated
  -n, --lines <n>     How many log entries to show (log; default 20)
      --for <time>    Keep the key unlocked this long at most: 15m, 8h, session
                      (ssh unlock; default: as its policy says)
      --accept-kdf-change
                      Log in although the server offers weaker key derivation
                      settings than this device knows (vault login)
      --api-key       Log in with a personal API key instead of the email (vault login)
      --force         End the agent's process if it does not stop when asked (stop)
  -V, --version       Print the version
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
    /// `chaveiro ssh new <name>`.
    SshNew {
        /// The key to make, with its name and policy.
        key: VaultNewSshKey,
        /// Print JSON.
        json: bool,
    },
    /// `chaveiro ssh import <file>`. The file is read when the command runs.
    SshImport {
        /// The private key file, as given.
        file: String,
        /// The item's name. `None` takes the key's comment, else the file's name.
        name: Option<String>,
        /// The item's notes.
        notes: Option<SecretText>,
        /// Mark the item as a favorite.
        favorite: bool,
        /// The key's policy.
        policy: VaultSshKeyPolicy,
        /// Print JSON.
        json: bool,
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
    /// `chaveiro vault add <name>`.
    VaultAdd {
        /// The new login, without its password.
        login: VaultLogin,
        /// Where the password comes from.
        password: PasswordSource,
        /// The other secrets to type when the command runs.
        asked: Vec<AskedSecret>,
        /// Print JSON.
        json: bool,
    },
    /// `chaveiro vault edit <item>`.
    VaultEdit {
        /// The item's id or name.
        item: String,
        /// What changes, without the password.
        changes: VaultLoginChanges,
        /// Where a new password comes from; `None` keeps the password.
        password: Option<PasswordSource>,
        /// The other secrets to type when the command runs.
        asked: Vec<AskedSecret>,
        /// Print JSON.
        json: bool,
    },
    /// `chaveiro vault rm <item>`.
    VaultRm {
        /// The item's id or name.
        item: String,
        /// Print JSON.
        json: bool,
    },
    /// `chaveiro vault generate`.
    VaultGenerate {
        /// What the password is made of.
        rules: PasswordRules,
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

/// Where the password of a login written to the vault comes from. Never an argument:
/// other users can read those in the process list, and the shell keeps them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordSource {
    /// Typed at the terminal without echo.
    Prompt,
    /// The first line of standard input.
    Stdin,
    /// Made here, to these rules.
    Generate(PasswordRules),
}

/// A secret option given without its value, typed without echo when the command runs, so
/// that it stays out of the process list and the shell's history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskedSecret {
    /// `--totp`: the TOTP secret.
    Totp,
    /// `--hidden-field <name>`: the value of the custom field at `index` of the fields
    /// the command sets, which waits with an empty value.
    HiddenField {
        /// The field's name.
        name: String,
        /// Its place among the fields.
        index: usize,
    },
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
const COMMANDS: &str = "status | ssh keys | ssh lock [<key>] | ssh unlock <key> | \
                        ssh new <name> | ssh import <file> | ssh setup | \
                        vault [unlock | lock | sync | list [<search>] | get <item> [<field>] | \
                        add <name> | edit <item> | rm <item> | generate | \
                        login [<email>] | logout] | gui | log | reload | stop | \
                        autostart [enable | disable]";

fn option_misplaced(option: &str, belongs_to: &str, words: &[String]) -> String {
    let (command, _) = command_words(words);
    let command = if command.is_empty() { "an unknown command" } else { command.as_str() };
    format!("({option}): expected it with {belongs_to} | received: it with {command}")
}

/// The words of `words` that name a command, joined, and how many words follow them.
/// Errors name a command by these and count the rest, never quote them: the rest may be
/// a secret given where an option's value was meant to go.
fn command_words(words: &[String]) -> (String, usize) {
    let subcommands: &[&str] = match words.first().map(String::as_str) {
        Some("ssh") => &["keys", "status", "lock", "unlock", "new", "import", "setup"],
        Some("vault") => &[
            "status", "unlock", "lock", "sync", "list", "get", "add", "edit", "rm", "generate",
            "login", "logout",
        ],
        Some("autostart") => &["enable", "disable"],
        Some("status" | "gui" | "log" | "reload" | "stop" | "help") => &[],
        _ => return (String::new(), words.len()),
    };
    let named =
        if words.get(1).is_some_and(|word| subcommands.contains(&word.as_str())) { 2 } else { 1 };
    (words.get(..named).unwrap_or_default().join(" "), words.len().saturating_sub(named))
}

/// What command `words` names expects after its name, for the error about the rest; `None`
/// for nothing.
fn arguments_expected(command: &str) -> Option<&'static str> {
    match command {
        "ssh lock" => Some("at most one key"),
        "ssh unlock" => Some("one key"),
        "ssh new" => Some("one name"),
        "ssh import" => Some("one key file"),
        "vault list" => Some("at most one search"),
        "vault get" => Some("one item and at most one field"),
        "vault add" => Some("one name"),
        "vault edit" | "vault rm" => Some("one item"),
        "vault login" => Some("at most one email"),
        _ => None,
    }
}

/// The error for `words`, which name no command in the shape it takes. `bare_totp` when
/// `--totp` came without `=`: the word after it was then most likely its value.
fn command_error(words: &[String], bare_totp: bool) -> String {
    let (command, rest) = command_words(words);
    if command.is_empty() {
        return format!(
            "(command): expected {COMMANDS} | received: an unknown command{}",
            if words.is_empty() { String::new() } else { format!(" of {} words", words.len()) }
        );
    }
    let expected = arguments_expected(&command);
    // A group name alone, or followed by a word that is not one of its commands.
    if expected.is_none() && rest > 0 && !command.contains(' ') {
        return format!(
            "({command}): expected {COMMANDS} | received: {rest} more {} no command",
            if rest == 1 { "word that names" } else { "words that name" }
        );
    }
    if rest == 0 {
        return format!(
            "({command}): expected {} | received: none",
            expected.unwrap_or("a command after it")
        );
    }
    let hint = if bare_totp {
        "; a TOTP secret goes as --totp=<secret>, or --totp alone asks for it"
    } else {
        "; options that carry a value take it as --option=value"
    };
    format!(
        "({command}): expected {} | received: {rest} more argument{}{hint}",
        expected.unwrap_or("nothing after it"),
        if rest == 1 { "" } else { "s" },
    )
}

/// The options of `vault add`, `vault edit` and `vault generate`, as given.
#[derive(Default)]
struct WriteOptions {
    /// Each option given, by name, to say which one a command does not take.
    given: Vec<&'static str>,
    name: Option<String>,
    username: Option<String>,
    uris: Option<Vec<String>>,
    notes: Option<SecretText>,
    totp: Option<SecretText>,
    fields: Vec<VaultCustomField>,
    /// The secrets given without a value, to type later.
    asked: Vec<AskedSecret>,
    remove_fields: Vec<String>,
    favorite: Option<bool>,
    password_prompt: bool,
    password_stdin: bool,
    /// `--generate`, with its rules when it has some.
    generate: Option<Option<String>>,
    /// The rules flags, applied in order over the rules of `--generate` or the default.
    rule_flags: Vec<RuleFlag>,
}

/// One flag that changes the password rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleFlag {
    Length(u32),
    NoLowercase,
    NoUppercase,
    NoDigits,
    NoSymbols,
    AvoidAmbiguous,
}

impl RuleFlag {
    fn apply(self, rules: &mut PasswordRules) {
        match self {
            Self::Length(length) => rules.length = length,
            Self::NoLowercase => rules.lowercase = false,
            Self::NoUppercase => rules.uppercase = false,
            Self::NoDigits => rules.digits = false,
            Self::NoSymbols => rules.symbols = false,
            Self::AvoidAmbiguous => rules.avoid_ambiguous = true,
        }
    }

    /// The flag a word of `--generate=<rules>` names: a length, or a flag's name without
    /// its dashes.
    fn from_rule(word: &str) -> Result<Self, String> {
        match word {
            "no-lowercase" => Ok(Self::NoLowercase),
            "no-uppercase" => Ok(Self::NoUppercase),
            "no-digits" => Ok(Self::NoDigits),
            "no-symbols" => Ok(Self::NoSymbols),
            "avoid-ambiguous" => Ok(Self::AvoidAmbiguous),
            length => length.parse().map(Self::Length).map_err(|_| {
                format!(
                    "(--generate rule): expected a length or no-lowercase | no-uppercase | \
                     no-digits | no-symbols | avoid-ambiguous | received: {length:?}"
                )
            }),
        }
    }
}

/// The value after `option`.
fn option_value(parser: &mut lexopt::Parser, option: &str, what: &str) -> Result<String, String> {
    let value = parser
        .value()
        .map_err(|_| format!("({option}): expected {what} after it | received: nothing"))?;
    value.into_string().map_err(|value| {
        format!("({option}): expected text | received: {value:?}, which is not UTF-8")
    })
}

/// A custom field given as `name=value`.
fn custom_field(
    option: &str,
    text: &str,
    hidden: Option<bool>,
) -> Result<VaultCustomField, String> {
    match text.split_once('=') {
        Some((name, value)) if !name.trim().is_empty() => Ok(VaultCustomField {
            name: name.to_owned(),
            value: SecretText::new(value.to_owned()),
            hidden,
            kind: None,
        }),
        // The value is left out: it may be a secret.
        _ => Err(format!(
            "({option}): expected name=value, with a name | received: {}",
            if text.contains('=') { "an empty name" } else { "no =" }
        )),
    }
}

impl WriteOptions {
    /// The option `--<long>` among these, as it is named in errors.
    fn named(long: &str) -> Option<&'static str> {
        LOGIN_OPTIONS
            .iter()
            .chain(&EDIT_ONLY_OPTIONS)
            .chain(&RULE_OPTIONS)
            .find(|option| option.strip_prefix("--") == Some(long))
            .copied()
    }

    /// Takes option `name`, one of [`WriteOptions::named`], and its value from `parser`.
    fn take(&mut self, name: &'static str, parser: &mut lexopt::Parser) -> Result<(), String> {
        self.given.push(name);
        match name {
            "--name" => self.name = Some(option_value(parser, name, "a name")?),
            "--username" => self.username = Some(option_value(parser, name, "a user name")?),
            "--uri" => self.uris.get_or_insert_default().push(option_value(parser, name, "a URI")?),
            "--notes" => self.notes = Some(SecretText::new(option_value(parser, name, "text")?)),
            // Only `--totp=<secret>` carries its value: a bare `--totp` asks for it, so
            // the word after it is never taken for a secret.
            "--totp" => match parser.optional_value() {
                Some(value) => {
                    let value = value.into_string().map_err(|_| {
                        "(--totp): expected text | received: a value that is not UTF-8".to_owned()
                    })?;
                    self.totp = Some(SecretText::new(value));
                }
                None if !self.asked.contains(&AskedSecret::Totp) => {
                    self.asked.push(AskedSecret::Totp);
                }
                None => {}
            },
            "--field" => {
                let text = Zeroizing::new(option_value(parser, name, "name=value")?);
                self.fields.push(custom_field(name, &text, None)?);
            }
            "--hidden-field" => {
                let text = Zeroizing::new(option_value(parser, name, "a name or name=value")?);
                // A name alone asks for the value.
                if text.contains('=') {
                    self.fields.push(custom_field(name, &text, Some(true))?);
                } else if text.trim().is_empty() {
                    return Err(
                        "(--hidden-field): expected a name or name=value | received: an empty \
                         name"
                            .to_owned(),
                    );
                } else {
                    self.asked.push(AskedSecret::HiddenField {
                        name: text.to_string(),
                        index: self.fields.len(),
                    });
                    self.fields.push(VaultCustomField {
                        name: text.to_string(),
                        value: SecretText::new(String::new()),
                        hidden: Some(true),
                        kind: None,
                    });
                }
            }
            "--remove-field" => self.remove_fields.push(option_value(parser, name, "a name")?),
            "--favorite" => self.favorite = Some(true),
            "--no-favorite" => self.favorite = Some(false),
            "--password" => self.password_prompt = true,
            "--password-stdin" => self.password_stdin = true,
            "--generate" => {
                let rules =
                    parser.optional_value().map(|rules| rules.to_string_lossy().into_owned());
                self.generate = Some(rules);
            }
            "--length" => {
                let text = option_value(parser, name, "a number")?;
                let length = text.parse().map_err(|_| {
                    format!("(--length): expected a number of characters | received: {text:?}")
                })?;
                self.rule_flags.push(RuleFlag::Length(length));
            }
            "--no-lowercase" => self.rule_flags.push(RuleFlag::NoLowercase),
            "--no-uppercase" => self.rule_flags.push(RuleFlag::NoUppercase),
            "--no-digits" => self.rule_flags.push(RuleFlag::NoDigits),
            "--no-symbols" => self.rule_flags.push(RuleFlag::NoSymbols),
            _ => self.rule_flags.push(RuleFlag::AvoidAmbiguous),
        }
        Ok(())
    }

    /// The rules of `--generate` and the rules flags, over the default ones.
    fn rules(&self) -> Result<PasswordRules, String> {
        let mut rules = PasswordRules::default();
        let spec = self.generate.clone().flatten().unwrap_or_default();
        for word in spec.split(',').map(str::trim).filter(|word| !word.is_empty()) {
            RuleFlag::from_rule(word)?.apply(&mut rules);
        }
        for flag in &self.rule_flags {
            flag.apply(&mut rules);
        }
        Ok(rules)
    }

    /// Where the password comes from: one of `--password`, `--password-stdin` and
    /// `--generate`, or none.
    fn password(&self) -> Result<Option<PasswordSource>, String> {
        let given: Vec<&str> = [
            ("--password", self.password_prompt),
            ("--password-stdin", self.password_stdin),
            ("--generate", self.generate.is_some()),
        ]
        .iter()
        .filter(|(_, given)| *given)
        .map(|(name, _)| *name)
        .collect();
        match given.as_slice() {
            [] => Ok(None),
            ["--password"] => Ok(Some(PasswordSource::Prompt)),
            ["--password-stdin"] => Ok(Some(PasswordSource::Stdin)),
            ["--generate"] => Ok(Some(PasswordSource::Generate(self.rules()?))),
            several => Err(format!(
                "({}): expected one source of the password | received: {}",
                several.join(", "),
                several.len()
            )),
        }
    }

    /// Refuses the first option given that is not in `takes`, naming the commands that
    /// take it.
    fn refuse_others(&self, takes: &[&str], words: &[String]) -> Result<(), String> {
        match self.given.iter().find(|option| !takes.contains(option)) {
            Some(option) => Err(option_misplaced(option, write_option_commands(option), words)),
            None => Ok(()),
        }
    }
}

/// The options `vault add` and `vault edit` both take.
const LOGIN_OPTIONS: [&str; 10] = [
    "--username",
    "--uri",
    "--notes",
    "--totp",
    "--field",
    "--hidden-field",
    "--favorite",
    "--password",
    "--password-stdin",
    "--generate",
];

/// The options only `vault edit` takes.
const EDIT_ONLY_OPTIONS: [&str; 3] = ["--name", "--remove-field", "--no-favorite"];

/// The rules flags.
const RULE_OPTIONS: [&str; 6] = [
    "--length",
    "--no-lowercase",
    "--no-uppercase",
    "--no-digits",
    "--no-symbols",
    "--avoid-ambiguous",
];

/// `vault add`, `vault edit` or `vault generate`, from `words` and `options`. `all_words`
/// are the words as typed, for errors.
fn write_command(
    options: WriteOptions,
    words: &[&str],
    json: bool,
    all_words: &[String],
) -> Result<Command, String> {
    let with_rules = |extra: &[&'static str]| -> Vec<&'static str> {
        let mut takes: Vec<&'static str> = LOGIN_OPTIONS.iter().chain(extra).copied().collect();
        // The rules belong to a password that is generated.
        if options.generate.is_some() {
            takes.extend(RULE_OPTIONS);
        }
        takes
    };
    match words {
        ["vault", "add", name] => {
            options.refuse_others(&with_rules(&[]), all_words)?;
            let password = options.password()?.unwrap_or(PasswordSource::Prompt);
            let login = VaultLogin {
                name: (*name).to_owned(),
                username: options.username,
                password: None,
                totp: options.totp,
                uris: options.uris.unwrap_or_default(),
                notes: options.notes,
                fields: options.fields,
                favorite: options.favorite.unwrap_or(false),
            };
            Ok(Command::VaultAdd { login, password, asked: options.asked, json })
        }
        ["vault", "edit", item] => {
            options.refuse_others(&with_rules(&EDIT_ONLY_OPTIONS), all_words)?;
            let password = options.password()?;
            let changes = VaultLoginChanges {
                name: options.name,
                username: options.username,
                password: None,
                totp: options.totp,
                notes: options.notes,
                uris: options.uris,
                fields: options.fields,
                remove_fields: options.remove_fields,
                favorite: options.favorite,
            };
            let nothing = changes == VaultLoginChanges::default()
                && password.is_none()
                && options.asked.is_empty();
            if nothing {
                return Err(format!(
                    "(vault edit {item}): expected a field to change, such as --username or \
                     --password | received: none"
                ));
            }
            Ok(Command::VaultEdit {
                item: (*item).to_owned(),
                changes,
                password,
                asked: options.asked,
                json,
            })
        }
        // `vault generate`, which takes the rules only.
        _ => {
            options.refuse_others(&RULE_OPTIONS, all_words)?;
            Ok(Command::VaultGenerate { rules: options.rules()? })
        }
    }
}

/// The commands that take write option `option`.
fn write_option_commands(option: &str) -> &'static str {
    if let Some(commands) =
        SSH_KEY_ITEM_OPTIONS.iter().find(|(name, _)| *name == option).map(|(_, commands)| *commands)
    {
        commands
    } else if RULE_OPTIONS.contains(&option) {
        "vault generate, or --generate"
    } else if EDIT_ONLY_OPTIONS.contains(&option) {
        "vault edit"
    } else {
        "vault add or vault edit"
    }
}

/// The write options a new SSH key item takes, and the commands that take each.
const SSH_KEY_ITEM_OPTIONS: [(&str, &str); 3] = [
    ("--name", "vault edit or ssh import"),
    ("--notes", "vault add, vault edit, ssh new or ssh import"),
    ("--favorite", "vault add, vault edit, ssh new or ssh import"),
];

/// The options only `ssh new` and `ssh import` take: the key type and its policy.
const SSH_KEY_OPTIONS: [&str; 9] = [
    "--type",
    "--gate",
    "--retain",
    "--max-retain",
    "--origins",
    "--relock-on",
    "--prompt",
    "--burst",
    "--no-burst",
];

/// The key type and policy options of `ssh new` and `ssh import`, as given.
#[derive(Default)]
struct SshKeyOptions {
    /// Each option given, by name, to say which one a command does not take.
    given: Vec<&'static str>,
    algorithm: Option<String>,
    policy: VaultSshKeyPolicy,
}

impl SshKeyOptions {
    /// The option `--<long>` among these.
    fn named(long: &str) -> Option<&'static str> {
        SSH_KEY_OPTIONS.iter().find(|option| option.strip_prefix("--") == Some(long)).copied()
    }

    /// Takes option `name`, one of [`SshKeyOptions::named`], and its value from `parser`.
    /// The values are checked by the agent, with the reader a sync uses, so that what is
    /// saved reads back as given.
    fn take(&mut self, name: &'static str, parser: &mut lexopt::Parser) -> Result<(), String> {
        self.given.push(name);
        let list = |text: String| -> Vec<String> {
            text.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(String::from)
                .collect()
        };
        let policy = &mut self.policy;
        match name {
            "--type" => self.algorithm = Some(option_value(parser, name, "a key type")?),
            "--gate" => policy.gate = Some(option_value(parser, name, "a gate")?),
            "--retain" => policy.retain = Some(option_value(parser, name, "a time")?),
            "--max-retain" => policy.max_retain = Some(option_value(parser, name, "a time")?),
            "--origins" => policy.origins = Some(list(option_value(parser, name, "a list")?)),
            "--relock-on" => policy.relock_on = Some(list(option_value(parser, name, "a list")?)),
            "--prompt" => policy.prompt = Some(option_value(parser, name, "a prompter")?),
            "--burst" => policy.burst = Some(true),
            _ => policy.burst = Some(false),
        }
        Ok(())
    }
}

/// `ssh new` or `ssh import`, from `words`, the write options and the key options.
/// `all_words` are the words as typed, for errors.
fn ssh_key_command(
    write: WriteOptions,
    key: SshKeyOptions,
    words: &[&str],
    json: bool,
    all_words: &[String],
) -> Result<Command, String> {
    let favorite = write.favorite.unwrap_or(false);
    match words {
        ["ssh", "import", file] => {
            write.refuse_others(&["--name", "--notes", "--favorite"], all_words)?;
            if key.algorithm.is_some() {
                return Err("(--type): expected it with ssh new | received: it with ssh import, \
                            where the file says the type"
                    .to_owned());
            }
            Ok(Command::SshImport {
                file: (*file).to_owned(),
                name: write.name,
                notes: write.notes,
                favorite,
                policy: key.policy,
                json,
            })
        }
        // `ssh new <name>`.
        [_, _, name, ..] => {
            write.refuse_others(&["--notes", "--favorite"], all_words)?;
            let algorithm = key.algorithm.unwrap_or_else(|| "ed25519".to_owned());
            Ok(Command::SshNew {
                key: VaultNewSshKey {
                    name: (*name).to_owned(),
                    material: SshKeyMaterial::Generate { algorithm },
                    notes: write.notes,
                    favorite,
                    policy: key.policy,
                },
                json,
            })
        }
        _ => Err(command_error(all_words, false)),
    }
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
    let mut write = WriteOptions::default();
    let mut ssh_key = SshKeyOptions::default();

    // Set right after a bare `--totp`: a word there is most likely the secret, meant as
    // its value, and is refused without being shown.
    let mut after_bare_totp = false;
    while let Some(argument) = parser.next().map_err(|error| error.to_string())? {
        if after_bare_totp && matches!(argument, Value(_)) {
            return Err("(--totp): expected --totp=<secret>, or --totp alone to type it | \
                        received: a word right after it, not shown here"
                .to_owned());
        }
        after_bare_totp = false;
        if let Long(long) = argument
            && let Some(name) = WriteOptions::named(long)
        {
            let asked_before = write.asked.len();
            write.take(name, &mut parser)?;
            after_bare_totp = name == "--totp" && write.asked.len() > asked_before;
            continue;
        }
        if let Long(long) = argument
            && let Some(name) = SshKeyOptions::named(long)
        {
            ssh_key.take(name, &mut parser)?;
            continue;
        }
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
                    "(option): expected --json | --public | --lines <n> | --for <time> | --accept-kdf-change | --api-key | --force | --version | --help, or one of vault add, edit and generate, or ssh new and import (see --help) | received: {}",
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
        ["ssh", "new" | "import", _] => ssh_key_command(
            std::mem::take(&mut write),
            std::mem::take(&mut ssh_key),
            &words_borrowed,
            json,
            &words,
        )?,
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
        ["vault", "add" | "edit", _] | ["vault", "generate"] => {
            write_command(std::mem::take(&mut write), &words_borrowed, json, &words)?
        }
        ["vault", "rm", item] => Command::VaultRm { item: (*item).to_owned(), json },
        ["gui"] => Command::Gui,
        ["log"] => Command::Log { lines: lines.unwrap_or(DEFAULT_LOG_LINES), json },
        ["reload"] => Command::Reload,
        ["stop"] if force => Command::ForceStop,
        ["stop"] => Command::Stop,
        ["autostart"] => Command::Autostart(AutostartAction::Status),
        ["autostart", "enable"] => Command::Autostart(AutostartAction::Enable),
        ["autostart", "disable"] => Command::Autostart(AutostartAction::Disable),
        _ => {
            return Err(command_error(&words, write.asked.contains(&AskedSecret::Totp)));
        }
    };

    // An option that the command ignores is a mistake worth saying, not swallowing.
    let takes_json = matches!(
        command,
        Command::Status { .. }
            | Command::SshKeys { .. }
            | Command::SshNew { .. }
            | Command::SshImport { .. }
            | Command::VaultStatus { .. }
            | Command::VaultList { .. }
            | Command::VaultGet { .. }
            | Command::VaultAdd { .. }
            | Command::VaultEdit { .. }
            | Command::VaultRm { .. }
            | Command::Log { .. }
    );
    if json && !takes_json {
        return Err(option_misplaced(
            "--json",
            "status, ssh keys, ssh new, ssh import, vault, vault list, vault get, vault add, \
             vault edit, vault rm or log",
            &words,
        ));
    }
    // Taken by the write commands above; left here, they were given to another one.
    write.refuse_others(&[], &words)?;
    if let Some(option) = ssh_key.given.first() {
        let commands = if *option == "--type" { "ssh new" } else { "ssh new or ssh import" };
        return Err(option_misplaced(option, commands, &words));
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
            "(--api-key): expected it with vault login | received: it with vault unlock"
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
            "(ssh unlock): expected one key | received: none"
        );
        assert_eq!(
            parse_all(&["vault", "open"]).unwrap_err(),
            format!("(vault): expected {COMMANDS} | received: 1 more word that names no command")
        );
        assert_eq!(
            parse_all(&["stauts", "now"]).unwrap_err(),
            format!("(command): expected {COMMANDS} | received: an unknown command of 2 words")
        );
        // An item is required, and one field at a time.
        assert_eq!(
            parse_all(&["vault", "get"]).unwrap_err(),
            "(vault get): expected one item and at most one field | received: none"
        );
        assert_eq!(
            parse_all(&["vault", "get", "a", "b", "c"]).unwrap_err(),
            "(vault get): expected one item and at most one field | received: 3 more arguments; \
             options that carry a value take it as --option=value"
        );
        assert!(parse_all(&["autostart", "now"]).unwrap_err().starts_with("(autostart): expected"));
        assert_eq!(
            parse_all(&["vault", "logout", "x"]).unwrap_err(),
            "(vault logout): expected nothing after it | received: 1 more argument; options that \
             carry a value take it as --option=value"
        );
    }

    /// A secret given where an option's value was meant to go never reaches an error, in
    /// any command.
    #[test]
    fn an_extra_argument_is_counted_never_shown() {
        const SECRET: &str = "JBSWY3DPEHPK3PXP-s3cr3t";
        let cases: [&[&str]; 9] = [
            &["vault", "add", "Mail", "--totp", SECRET],
            &["vault", "add", "Mail", SECRET],
            &["vault", "edit", "Mail", SECRET, "--username", "ana"],
            &["vault", "rm", "Mail", SECRET],
            &["vault", "get", "Mail", "password", SECRET],
            &["ssh", "unlock", "work", SECRET],
            &["status", SECRET],
            &[SECRET],
            &["vault", "unlock", SECRET, "--json"],
        ];
        for arguments in cases {
            let error = parse_all(arguments).unwrap_err();
            assert!(
                !error.contains(SECRET) && !error.contains("s3cr3t"),
                "({arguments:?}): expected an error without the extra argument | received: {error}"
            );
        }
        assert_eq!(
            parse_all(&["vault", "add", "Mail", "--totp", SECRET]).unwrap_err(),
            "(--totp): expected --totp=<secret>, or --totp alone to type it | received: a word \
             right after it, not shown here"
        );
        assert_eq!(
            parse_all(&["vault", "add", "Mail", SECRET]).unwrap_err(),
            "(vault add): expected one name | received: 2 more arguments; options that carry a \
             value take it as --option=value"
        );
        // After a bare --totp and another option, the hint points at --totp=.
        assert!(
            parse_all(&["vault", "add", "--totp", "--favorite", "Mail", SECRET])
                .unwrap_err()
                .ends_with("a TOTP secret goes as --totp=<secret>, or --totp alone asks for it")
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
            "(--json): expected it with status, ssh keys, ssh new, ssh import, vault, vault list, vault get, vault add, vault edit, vault rm or log | received: it with stop"
        );
        assert_eq!(
            parse_all(&["vault", "unlock", "--json"]).unwrap_err(),
            "(--json): expected it with status, ssh keys, ssh new, ssh import, vault, vault list, vault get, vault add, vault edit, vault rm or log | received: it with vault unlock"
        );
        assert_eq!(
            parse_all(&["status", "--public"]).unwrap_err(),
            "(--public): expected it with ssh keys | received: it with status"
        );
        assert_eq!(
            parse_all(&["ssh", "lock", "-n", "3"]).unwrap_err(),
            "(--lines): expected it with log | received: it with ssh lock"
        );
        assert_eq!(
            parse_all(&["vault", "unlock", "--accept-kdf-change"]).unwrap_err(),
            "(--accept-kdf-change): expected it with vault login | received: it with vault unlock"
        );
        assert_eq!(
            parse_all(&["ssh", "keys", "--json", "--public"]).unwrap_err(),
            "(--json, --public): expected one output format | received: both"
        );
        assert_eq!(
            parse_all(&["vault", "unlock", "--for", "1h"]).unwrap_err(),
            "(--for): expected it with ssh unlock | received: it with vault unlock"
        );
        assert_eq!(
            parse_all(&["ssh", "lock", "--force"]).unwrap_err(),
            "(--force): expected it with stop | received: it with ssh lock"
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
            "vault add <name>",
            "vault edit <item>",
            "vault rm <item>",
            "vault generate",
            "ssh new <name>",
            "ssh import <file>",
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
        ]
        .into_iter()
        .chain(LOGIN_OPTIONS)
        .chain(EDIT_ONLY_OPTIONS)
        .chain(RULE_OPTIONS)
        .chain(SSH_KEY_OPTIONS)
        {
            assert!(USAGE.contains(word), "usage lacks {word}");
        }
    }

    /// The column where every description in the Commands and Options blocks starts.
    const DESCRIPTION_COLUMN: usize = 22;

    /// The lines of the usage block that starts with `heading` and ends at a blank line.
    fn usage_block(heading: &str) -> Vec<&'static str> {
        USAGE
            .lines()
            .skip_while(|line| *line != heading)
            .skip(1)
            .take_while(|line| !line.is_empty())
            .collect()
    }

    /// What is wrong with the layout of `lines`, one message per bad line.
    ///
    /// A line is a name (indented 2, or 6 for an option without a short form) or a
    /// continuation of the description above (indented to [`DESCRIPTION_COLUMN`]). A
    /// name's description starts at that column, after two spaces at least; a name too
    /// long for that leaves its description to the next line.
    fn usage_layout_problems(lines: &[&str]) -> Vec<String> {
        let mut problems = Vec::new();
        // Whether the line above leaves a description to come on the next line.
        let mut description_due = false;
        for (index, line) in lines.iter().enumerate() {
            let indent = line.len() - line.trim_start().len();
            if indent == DESCRIPTION_COLUMN {
                if index == 0 {
                    problems.push(format!(
                        "({line:?}): expected a name first | received: a continuation"
                    ));
                }
                description_due = false;
                continue;
            }
            if indent != 2 && indent != 6 {
                problems.push(format!(
                    "({line:?}): expected indent 2 or 6 for a name, {DESCRIPTION_COLUMN} for a \
                     continuation | received: {indent}"
                ));
                // Most likely a continuation set off by a few spaces: it is reported, and the
                // name above does not get a second report.
                description_due = false;
                continue;
            }
            if description_due && index > 0 && !lines[index - 1].trim_end().ends_with(',') {
                problems.push(format!(
                    "({:?}): expected its description on the next line | received: none",
                    lines[index - 1]
                ));
            }
            // The description starts after the first gap of two spaces or more.
            match line[indent..].find("  ") {
                Some(gap) => {
                    let column = line.len() - line[indent + gap..].trim_start().len();
                    if column != DESCRIPTION_COLUMN {
                        problems.push(format!(
                            "({line:?}): expected the description at column \
                             {DESCRIPTION_COLUMN} | received: column {column}"
                        ));
                    }
                    description_due = false;
                }
                None => {
                    let name_end = line.len();
                    if name_end + 2 <= DESCRIPTION_COLUMN {
                        problems.push(format!(
                            "({line:?}): expected the description on the same line, at column \
                             {DESCRIPTION_COLUMN}, as the name fits | received: none"
                        ));
                    }
                    description_due = true;
                }
            }
        }
        if description_due {
            problems.push(format!(
                "({:?}): expected a description on the next line | received: the end of the block",
                lines.last().copied().unwrap_or_default()
            ));
        }
        problems
    }

    #[test]
    fn usage_descriptions_line_up_at_one_column() {
        for heading in ["Commands:", "Options:"] {
            let lines = usage_block(heading);
            assert!(
                lines.len() > 10,
                "({heading}): expected a block of lines | received: {lines:?}"
            );
            let problems = usage_layout_problems(&lines);
            assert!(problems.is_empty(), "({heading}) layout:\n{}", problems.join("\n"));
        }
    }

    #[test]
    fn usage_layout_check_names_each_misplaced_description() {
        let problems = usage_layout_problems(&[
            "  log              The latest entries",
            "  -V, --version      Print the version",
            "  vault list [<search>]",
            "                      The items",
            "  short",
            "                    off by two",
        ]);
        assert_eq!(
            problems,
            [
                "(\"  log              The latest entries\"): expected the description at column \
                 22 | received: column 19",
                "(\"  -V, --version      Print the version\"): expected the description at column \
                 22 | received: column 21",
                "(\"  short\"): expected the description on the same line, at column 22, as the \
                 name fits | received: none",
                "(\"                    off by two\"): expected indent 2 or 6 for a name, 22 for \
                 a continuation | received: 20",
            ]
        );
    }

    fn secret(text: &str) -> SecretText {
        SecretText::new(text.to_owned())
    }

    #[test]
    fn vault_add_takes_the_login_and_asks_for_the_password_by_default() {
        let added = parse_all(&[
            "vault",
            "add",
            "Mail",
            "--username",
            "ana",
            "--uri",
            "https://mail.example.com",
            "--uri=https://webmail.example.com",
            "--notes",
            "recovery codes in the safe",
            "--totp=JBSWY3DPEHPK3PXP",
            "--field",
            "account=42",
            "--hidden-field",
            "pin=1=2",
            "--favorite",
            "--json",
        ]);
        let login = VaultLogin {
            name: "Mail".into(),
            username: Some("ana".into()),
            password: None,
            totp: Some(secret("JBSWY3DPEHPK3PXP")),
            uris: vec!["https://mail.example.com".into(), "https://webmail.example.com".into()],
            notes: Some(secret("recovery codes in the safe")),
            fields: vec![
                VaultCustomField {
                    name: "account".into(),
                    value: secret("42"),
                    hidden: None,
                    kind: None,
                },
                // Split at the first `=`: a value may hold one.
                VaultCustomField {
                    name: "pin".into(),
                    value: secret("1=2"),
                    hidden: Some(true),
                    kind: None,
                },
            ],
            favorite: true,
        };
        assert_eq!(
            added,
            Ok(Command::VaultAdd {
                login,
                password: PasswordSource::Prompt,
                asked: Vec::new(),
                json: true
            })
        );
        let stdin = parse_all(&["vault", "add", "Mail", "--password-stdin"]).unwrap();
        assert!(
            matches!(stdin, Command::VaultAdd { password: PasswordSource::Stdin, .. }),
            "received: {stdin:?}"
        );
    }

    #[test]
    fn vault_edit_changes_only_what_is_given() {
        let edited = parse_all(&[
            "vault",
            "edit",
            "GitHub",
            "--name",
            "GitHub (work)",
            "--username",
            "",
            "--remove-field",
            "pin",
            "--no-favorite",
            "--password",
        ]);
        let changes = VaultLoginChanges {
            name: Some("GitHub (work)".into()),
            username: Some(String::new()),
            remove_fields: vec!["pin".into()],
            favorite: Some(false),
            ..VaultLoginChanges::default()
        };
        assert_eq!(
            edited,
            Ok(Command::VaultEdit {
                item: "GitHub".into(),
                changes,
                password: Some(PasswordSource::Prompt),
                asked: Vec::new(),
                json: false,
            })
        );
        assert_eq!(
            parse_all(&["vault", "edit", "GitHub"]).unwrap_err(),
            "(vault edit GitHub): expected a field to change, such as --username or --password \
             | received: none"
        );
    }

    #[test]
    fn secret_options_without_a_value_are_typed_when_the_command_runs() {
        let added = parse_all(&[
            "vault",
            "add",
            "Mail",
            "--field",
            "team=infra",
            "--hidden-field",
            "pin",
            "--totp",
            "--username",
            "ana",
        ])
        .unwrap();
        let Command::VaultAdd { login, asked, .. } = added else {
            panic!("(vault add): expected the add command | received: {added:?}");
        };
        assert_eq!(
            asked,
            [AskedSecret::HiddenField { name: "pin".into(), index: 1 }, AskedSecret::Totp]
        );
        // The bare --totp did not take the next option as its value.
        assert_eq!((login.totp, login.username.as_deref()), (None, Some("ana")));
        assert_eq!(
            login.fields[1],
            VaultCustomField {
                name: "pin".into(),
                value: secret(""),
                hidden: Some(true),
                kind: None
            }
        );

        // An edit with only a secret to type changes something.
        let edited = parse_all(&["vault", "edit", "GitHub", "--totp"]).unwrap();
        assert!(
            matches!(&edited, Command::VaultEdit { asked, .. } if asked == &[AskedSecret::Totp]),
            "(vault edit --totp): expected the TOTP asked for | received: {edited:?}"
        );
        assert_eq!(
            parse_all(&["vault", "add", "Mail", "--hidden-field", " "]).unwrap_err(),
            "(--hidden-field): expected a name or name=value | received: an empty name"
        );
        // --field has no secret to type: its value is still required.
        assert_eq!(
            parse_all(&["vault", "add", "Mail", "--field", "team"]).unwrap_err(),
            "(--field): expected name=value, with a name | received: no ="
        );
    }

    #[test]
    fn vault_rm_and_generate_are_recognized() {
        assert_eq!(
            parse_all(&["vault", "rm", "GitHub"]),
            Ok(Command::VaultRm { item: "GitHub".into(), json: false })
        );
        assert_eq!(
            parse_all(&["vault", "generate"]),
            Ok(Command::VaultGenerate { rules: PasswordRules::default() })
        );
    }

    #[test]
    fn password_rules_come_from_generate_then_the_flags() {
        let rules = |arguments: &[&str]| match parse_all(arguments) {
            Ok(Command::VaultGenerate { rules }) => rules,
            Ok(Command::VaultAdd { password: PasswordSource::Generate(rules), .. }) => rules,
            other => panic!("({arguments:?}): expected password rules | received: {other:?}"),
        };
        let expected = PasswordRules {
            length: 32,
            symbols: false,
            avoid_ambiguous: true,
            ..PasswordRules::default()
        };
        assert_eq!(
            rules(&["vault", "generate", "--length", "32", "--no-symbols", "--avoid-ambiguous"]),
            expected
        );
        assert_eq!(
            rules(&["vault", "add", "Mail", "--generate=32,no-symbols,avoid-ambiguous"]),
            expected
        );
        // A flag after the rules wins.
        assert_eq!(
            rules(&[
                "vault",
                "add",
                "Mail",
                "--generate=16,no-symbols",
                "--length",
                "32",
                "--avoid-ambiguous"
            ]),
            expected
        );
        assert_eq!(
            rules(&["vault", "add", "Mail", "--generate"]),
            PasswordRules::default(),
            "(--generate without rules): expected the default"
        );
        assert_eq!(
            parse_all(&["vault", "add", "Mail", "--generate=32,short"]).unwrap_err(),
            "(--generate rule): expected a length or no-lowercase | no-uppercase | no-digits | \
             no-symbols | avoid-ambiguous | received: \"short\""
        );
        assert_eq!(
            parse_all(&["vault", "generate", "--length", "many"]).unwrap_err(),
            "(--length): expected a number of characters | received: \"many\""
        );
    }

    #[test]
    fn ssh_new_and_import_take_a_name_or_file_their_policy_and_item_options() {
        let new = parse_all(&[
            "ssh",
            "new",
            "laptop",
            "--gate",
            "none",
            "--origins",
            "local, wsl",
            "--retain=8h",
            "--no-burst",
            "--favorite",
            "--json",
        ])
        .unwrap();
        assert_eq!(
            new,
            Command::SshNew {
                key: VaultNewSshKey {
                    name: "laptop".into(),
                    material: SshKeyMaterial::Generate { algorithm: "ed25519".into() },
                    notes: None,
                    favorite: true,
                    policy: VaultSshKeyPolicy {
                        gate: Some("none".into()),
                        retain: Some("8h".into()),
                        origins: Some(vec!["local".into(), "wsl".into()]),
                        burst: Some(false),
                        ..VaultSshKeyPolicy::default()
                    },
                },
                json: true,
            }
        );
        let Ok(Command::SshNew { key, .. }) = parse_all(&["ssh", "new", "x", "--type", "rsa"])
        else {
            panic!("(ssh new --type rsa): expected the command, refused by the agent");
        };
        assert_eq!(key.material, SshKeyMaterial::Generate { algorithm: "rsa".into() });

        assert_eq!(
            parse_all(&[
                "ssh",
                "import",
                "~/.ssh/id_ed25519",
                "--name",
                "work",
                "--notes",
                "from the old laptop",
                "--relock-on",
                "lock,sleep",
                "--max-retain",
                "1d",
                "--prompt",
                "terminal",
                "--burst",
            ])
            .unwrap(),
            Command::SshImport {
                file: "~/.ssh/id_ed25519".into(),
                name: Some("work".into()),
                notes: Some(SecretText::new("from the old laptop".into())),
                favorite: false,
                policy: VaultSshKeyPolicy {
                    max_retain: Some("1d".into()),
                    relock_on: Some(vec!["lock".into(), "sleep".into()]),
                    prompt: Some("terminal".into()),
                    burst: Some(true),
                    ..VaultSshKeyPolicy::default()
                },
                json: false,
            }
        );
    }

    #[test]
    fn ssh_key_options_belong_to_ssh_new_and_import() {
        for (words, error) in [
            (
                &["ssh", "keys", "--gate", "none"][..],
                "(--gate): expected it with ssh new or ssh import | received: it with ssh keys",
            ),
            (
                &["ssh", "import", "key", "--type", "ed25519"],
                "(--type): expected it with ssh new | received: it with ssh import, where the \
                 file says the type",
            ),
            (
                &["vault", "add", "Mail", "--type", "ed25519"],
                "(--type): expected it with ssh new | received: it with vault add",
            ),
            (
                &["ssh", "new", "laptop", "--name", "other"],
                "(--name): expected it with vault edit or ssh import | received: it with ssh new",
            ),
            (
                &["ssh", "new", "laptop", "--username", "ana"],
                "(--username): expected it with vault add or vault edit | received: it with ssh \
                 new",
            ),
            (
                &["ssh", "import", "key", "--no-favorite"],
                "(--no-favorite): expected it with vault edit | received: it with ssh import",
            ),
            (&["ssh", "new"], "(ssh new): expected one name | received: none"),
            (
                &["ssh", "import", "a", "b"],
                "(ssh import): expected one key file | received: 2 more arguments; options that \
                 carry a value take it as --option=value",
            ),
            (
                &["ssh", "new", "x", "--gate"],
                "(--gate): expected a gate after it | received: nothing",
            ),
        ] {
            assert_eq!(parse_all(words).unwrap_err(), error, "({words:?})");
        }
    }

    #[test]
    fn write_options_belong_to_the_commands_that_take_them() {
        assert_eq!(
            parse_all(&["vault", "add", "Mail", "--password-stdin", "--generate"]).unwrap_err(),
            "(--password-stdin, --generate): expected one source of the password | received: 2"
        );
        assert_eq!(
            parse_all(&["vault", "add", "Mail", "--remove-field", "pin"]).unwrap_err(),
            "(--remove-field): expected it with vault edit | received: it with vault add"
        );
        assert_eq!(
            parse_all(&["vault", "add", "Mail", "--length", "32"]).unwrap_err(),
            "(--length): expected it with vault generate, or --generate | received: it with \
             vault add"
        );
        assert_eq!(
            parse_all(&["vault", "generate", "--username", "ana"]).unwrap_err(),
            "(--username): expected it with vault add or vault edit | received: it with \
             vault generate"
        );
        assert_eq!(
            parse_all(&["vault", "get", "Mail", "--favorite"]).unwrap_err(),
            "(--favorite): expected it with vault add, vault edit, ssh new or ssh import | \
             received: it with vault get"
        );
        assert!(parse_all(&["vault", "generate", "--json"]).unwrap_err().starts_with("(--json)"));
        // The value of a custom field may be a secret: an error leaves it out.
        let error = parse_all(&["vault", "add", "Mail", "--hidden-field", "=hunter2"]).unwrap_err();
        assert_eq!(
            error,
            "(--hidden-field): expected name=value, with a name | received: an empty name"
        );
        assert_eq!(
            parse_all(&["vault", "add", "Mail", "--field", "hunter2"]).unwrap_err(),
            "(--field): expected name=value, with a name | received: no ="
        );
        assert_eq!(
            parse_all(&["vault", "add", "Mail", "--username"]).unwrap_err(),
            "(--username): expected a user name after it | received: nothing"
        );
    }
}
