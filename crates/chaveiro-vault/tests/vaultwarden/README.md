# Vaultwarden for the integration tests

The tests in `crates/chaveiro-vault/tests/` run only when
`CHAVEIRO_TEST_VAULTWARDEN_URL` is set. Each test registers a random account, so the
server can be empty and shared.

```sh
docker compose -f crates/chaveiro-vault/tests/vaultwarden/compose.yaml up -d --wait
CHAVEIRO_TEST_VAULTWARDEN_URL=http://127.0.0.1:8224 cargo nextest run -p chaveiro-vault --test vaultwarden
```

Stop it with `docker compose -f crates/chaveiro-vault/tests/vaultwarden/compose.yaml down`.
