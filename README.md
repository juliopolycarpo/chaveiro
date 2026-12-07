# chaveiro

An SSH agent that asks before it signs, and a desktop client for servers that speak the
Bitwarden client API. Written in Rust for Linux and Windows.

> chaveiro is an independent project. It is not affiliated with, endorsed by, or sponsored
> by Bitwarden, Inc. "Bitwarden" is a trademark of Bitwarden, Inc.

**Status:** early development. Nothing here is ready for real keys yet.

## Why

A stock `ssh-agent` signs for any process that can reach its socket. A script, a build
dependency or a coding agent running as you can log in to your servers and sign commits
without you noticing. chaveiro puts a policy in front of every signature:

- each key has its own rule: how long it stays unlocked, what every use requires (nothing,
  one click, or the passphrase), and where requests may come from (this machine, WSL, or a
  named host through agent forwarding);
- the approval dialog names the process that asked, the host it is logging in to, and
  whether it is a login or a signature over a file;
- keys come from two places in one list: SSH key items in your vault, and
  passphrase-encrypted OpenSSH files that never leave the device.

## Development

The toolchain is pinned in `rust-toolchain.toml`. Tests run with
[cargo-nextest](https://nexte.st), licences and advisories with
[cargo-deny](https://embarkstudios.github.io/cargo-deny/), and the changelog comes from
[git-cliff](https://git-cliff.org).

```sh
cargo nextest run --workspace     # unit and integration tests
cargo test --workspace --doc      # doctests, which nextest does not run
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check
git cliff --unreleased            # preview the next changelog section
```

Commits follow [Conventional Commits](https://www.conventionalcommits.org).

## License

The application is licensed under [GPL-3.0-or-later](LICENSE). The reusable library crates
(`chaveiro-ssh-parse` and its siblings, each with its own licence files) are licensed under
MIT OR Apache-2.0.
