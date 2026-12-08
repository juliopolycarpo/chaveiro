# Vaultwarden for the integration tests

Two test files run against a real server, and only when
`CHAVEIRO_TEST_VAULTWARDEN_URL` is set:

- `crates/chaveiro-vault/tests/vaultwarden.rs`: the vault client. Logins, second factors,
  every item type, offline unlock.
- `crates/chaveiro-agent/tests/vaultwarden.rs`: the daemon with that client. A login
  through the control channel, signatures with vault keys, a sync, a lock, a logout.

Each test registers a random account and creates its own items (`seed.rs` here does both),
so the server can be empty and shared.

```sh
docker compose -f crates/chaveiro-vault/tests/vaultwarden/compose.yaml up -d --wait
export CHAVEIRO_TEST_VAULTWARDEN_URL=http://127.0.0.1:8224
cargo nextest run -p chaveiro-vault -p chaveiro-agent --test vaultwarden
```

Stop it with `docker compose -f crates/chaveiro-vault/tests/vaultwarden/compose.yaml down`.
