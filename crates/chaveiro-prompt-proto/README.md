# chaveiro-prompt-proto

The contract between a secrets daemon and the approval prompter it spawns: who is asking,
for what, and what the user decided.

The daemon starts the prompter as a child process and exchanges
[JSON Lines](https://jsonlines.org) over the child's stdin and stdout:

```text
daemon  -> prompter   PromptRequest        what to show and what to ask for
prompter -> daemon    PromptResponse       the decision, and the secret if one was asked
daemon  -> prompter   Verdict              accepted, rejected (ask again) or cancelled
```

```json
{"version":1,"id":"42","ask":"confirm",
 "subject":{"type":"ssh-key","name":"infra","fingerprint":"SHA256:...","algorithm":"ED25519","source":"file"},
 "action":{"type":"ssh-login","user":"root","host":"web1.example.com"},
 "origin":{"type":"local"},
 "process":{"pid":4711,"name":"ssh","ancestors":["git","bash"]},
 "burst-seconds":30,"timeout-ms":90000}
```

```json
{"id":"42","decision":"approve"}
```

A non-zero exit, malformed output or a missed deadline counts as a denial, so a prompter
can fail but cannot approve by accident.

The `change-policy` action asks to approve an edit of a key's policy. It lists each
setting that changes, its value before and after, and whether the change loosens the key:

```json
{"type":"change-policy","changes":[
  {"setting":"gate","from":"confirm","to":"none","loosens":true},
  {"setting":"relock_on","from":"[]","to":"[screen-lock]"}]}
```

A prompter should mark a loosening change and start on its refusing button. The action
came after the first release of version 1: a prompter that does not know it fails to read
the request, and the edit is denied.

The `reload-configuration` action, with the `configuration` subject, asks to approve a
configuration file that was edited and loosens one or more keys or settings. Each key
carries all its changes; `added` marks a key the daemon did not serve before, compared
with the defaults. `passphrase-of` names the key whose passphrase an `ask` of
`passphrase` wants:

```json
{"type":"reload-configuration",
 "keys":[{"name":"work","fingerprint":"SHA256:...","source":"file","changes":[
   {"setting":"gate","from":"confirm","to":"none","loosens":true}]}],
 "settings":[{"setting":"vault.cli_gate","from":"confirm","to":"none","loosens":true}],
 "passphrase-of":"work"}
```

It came later than `change-policy`, with the same rule: a prompter that does not know the
action or the subject fails to read the request, and the reload is denied. Any program
that honors the contract can replace
the stock prompter: a GNOME Shell system prompt, a Win32 dialog, a terminal UI.

The crate holds the serde types and the line framing, nothing else.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
