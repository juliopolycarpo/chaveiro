// SPDX-License-Identifier: GPL-3.0-or-later

//! End-to-end tests against a real Vaultwarden. They run only when
//! `CHAVEIRO_TEST_VAULTWARDEN_URL` is set (see `tests/vaultwarden/README.md`) and print a
//! note otherwise. Each test registers a random account with client-side key generation
//! and creates its own items, so any empty or shared server works.

// The helpers are test code outside `#[test]` functions, where the workspace's in-test
// allowances do not reach.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test setup: a failure should stop the test with its message"
)]

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chaveiro_core::policy::{Gate, OriginRule, PromptMode};
use chaveiro_vault::account::{
    Account, AccountError, AccountStatus, AccountWarning, KdfChange, LoginMethod, MemoryTokenStore,
    SystemClock, SystemRng, system_rng,
};
use chaveiro_vault::api::{
    ApiError, ApiKey, Method, SecondFactor, ServerUrl, TwoFactorProvider, UreqTransport,
};
use chaveiro_vault::crypto::CryptoError;
use chaveiro_vault::crypto::totp::Totp;
use chaveiro_vault::model::{FieldKind, ItemFormat, ItemType, Readability, SecretField};
use serde_json::json;

#[path = "vaultwarden/seed.rs"]
mod seed;

use seed::{ITERATIONS, Seeded, call_ok, field, hidden, random_hex, register, server_url, text};

const TOTP_SEED: &str = "JBSWY3DPEHPK3PXP";
// A made-up Ed25519 public key with the real blob layout; the server stores it as text.
const SSH_PUBLIC_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMlVkXwN8YFfq+GJ5d3iGjc5dFTKDtTKSI3ef9wEj9rS chaveiro-test";
const SSH_FINGERPRINT: &str = "SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8";
const SSH_PRIVATE_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nnot a real key, stored and returned as text\n-----END OPENSSH PRIVATE KEY-----\n";

type LiveAccount = Account<UreqTransport, MemoryTokenStore, SystemClock, SystemRng>;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// A directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("chaveiro-vault-it-{}", random_hex(8))))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Seeded {
    fn open(&self, dir: &TempDir) -> LiveAccount {
        Account::open(
            UreqTransport::new(),
            ServerUrl::parse(&self.url).unwrap(),
            &dir.0,
            MemoryTokenStore::new(),
            SystemClock,
            system_rng(),
        )
        .unwrap()
    }
}

#[test]
fn password_login_reads_every_item_type_and_unlocks_offline() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    let login = seeded.create_item(1, &json!({
        "name": "Example login", "notes": "login notes",
        "login": {"username": "alice", "password": "login-password", "totp": TOTP_SEED, "uris": [{"uri": "https://example.com", "match": null}]},
        "fields": [hidden("pin", "4321")],
    }));
    let note = seeded.create_item(
        2,
        &json!({"name": "A note", "notes": "secret note", "secureNote": {"type": 0}}),
    );
    let card = seeded.create_item(3, &json!({
        "name": "Card", "card": {"cardholderName": "Alice", "brand": "Visa", "number": "4111111111111111", "expMonth": "12", "expYear": "2030", "code": "321"},
    }));
    let identity = seeded.create_item(4, &json!({
        "name": "Identity", "identity": {"firstName": "Alice", "lastName": "Doe", "ssn": "078-05-1120", "passportNumber": "X1234567", "licenseNumber": "D7654321"},
    }));
    let ssh = seeded.create_item(5, &json!({
        "name": "Deploy key",
        "sshKey": {"privateKey": SSH_PRIVATE_KEY, "publicKey": SSH_PUBLIC_KEY, "keyFingerprint": SSH_FINGERPRINT},
        "fields": [
            text("chaveiro.gate", "none"),
            text("chaveiro.origins", "local,wsl"),
            text("chaveiro.burst", "false"),
            text("chaveiro.prompt", "loud"),
        ],
    }));

    let dir = TempDir::new();
    let mut account = seeded.open(&dir);
    let report = account
        .login_with_password(&seeded.email, &seeded.password, None, KdfChange::RefuseWeaker)
        .unwrap();
    assert_eq!(report.warnings, [AccountWarning::KdfBelowRecommended { iterations: ITERATIONS }]);
    assert_eq!(
        account.status(),
        AccountStatus::Unlocked { email: seeded.email.clone(), login_required: false }
    );

    let vault = account.vault().unwrap();
    assert_eq!(vault.items().count(), 5);
    for item in vault.items() {
        assert_eq!(item.readability, Readability::Full, "{}: {:?}", item.name, item.readability);
        assert_eq!(item.format, ItemFormat::FieldLevel);
    }
    let summary = vault.item(&login).unwrap();
    assert_eq!((summary.item_type, summary.subtitle.as_deref()), (ItemType::Login, Some("alice")));
    assert_eq!(summary.uris, ["https://example.com"]);
    assert!(summary.has_password && summary.has_totp);
    assert_eq!(summary.fields[0].kind, FieldKind::Hidden);
    let card_summary = vault.item(&card).unwrap();
    assert_eq!(card_summary.subtitle.as_deref(), Some("Visa, *1111"));
    assert_eq!(vault.item(&identity).unwrap().subtitle.as_deref(), Some("Alice Doe"));

    let reveal =
        |id: &str, field: SecretField| vault.reveal(id, field).unwrap().as_str().to_owned();
    assert_eq!(reveal(&login, SecretField::Password), "login-password");
    assert_eq!(reveal(&login, SecretField::Notes), "login notes");
    assert_eq!(reveal(&login, SecretField::CustomField(0)), "4321");
    assert_eq!(reveal(&note, SecretField::Notes), "secret note");
    assert_eq!(reveal(&card, SecretField::CardNumber), "4111111111111111");
    assert_eq!(reveal(&card, SecretField::CardCode), "321");
    assert_eq!(reveal(&identity, SecretField::Ssn), "078-05-1120");
    assert_eq!(reveal(&identity, SecretField::PassportNumber), "X1234567");
    assert_eq!(reveal(&identity, SecretField::LicenseNumber), "D7654321");
    assert_eq!(reveal(&ssh, SecretField::SshPrivateKey), SSH_PRIVATE_KEY);
    let at = now();
    let code = vault.totp(&login, at).unwrap();
    assert_eq!(code.code, Totp::parse(TOTP_SEED).unwrap().generate(at));

    let keys = account.ssh_keys();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].public_key.as_deref(), Some(SSH_PUBLIC_KEY));
    assert_eq!(keys[0].fingerprint.as_deref(), Some(SSH_FINGERPRINT));
    let ssh_summary = vault.item(&ssh).unwrap();
    let policy = &ssh_summary.ssh_key.as_ref().unwrap().policy;
    assert_eq!(policy.gate, Gate::None);
    assert_eq!(policy.origins, [OriginRule::Local, OriginRule::Wsl]);
    assert!(!policy.burst);
    assert_eq!(policy.prompt, PromptMode::GuiOnly, "the invalid prompt value is strict");
    assert_eq!(
        ssh_summary.warnings.len(),
        1,
        "the invalid prompt value: {:?}",
        ssh_summary.warnings
    );

    account.sync().unwrap();
    account.lock();
    assert_eq!(account.ssh_keys(), keys, "the locked list comes from the cache");
    assert_eq!(
        account.unlock("wrong").unwrap_err(),
        AccountError::Crypto(CryptoError::WrongPassword)
    );
    drop(account);

    // A fresh process: offline unlock from the cache alone.
    let mut reopened = seeded.open(&dir);
    assert!(matches!(reopened.status(), AccountStatus::Locked { .. }));
    reopened.unlock(&seeded.password).unwrap();
    assert_eq!(
        reopened.vault().unwrap().reveal(&card, SecretField::CardCode).unwrap().as_str(),
        "321"
    );
    reopened.logout().unwrap();
    assert_eq!(reopened.status(), AccountStatus::LoggedOut { reason: None });
}

#[test]
fn a_wrong_password_is_refused_by_the_server() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    let dir = TempDir::new();
    let mut account = seeded.open(&dir);
    assert_eq!(
        account
            .login_with_password(&seeded.email, "not the password", None, KdfChange::RefuseWeaker)
            .unwrap_err(),
        AccountError::Api(ApiError::WrongCredentials)
    );
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
}

/// The personal API key of `seeded`, as the web vault's "View API key" shows it.
fn api_key_of(seeded: &Seeded) -> ApiKey {
    let answer = call_ok(
        &seeded.url,
        Method::Post,
        "/api/accounts/api-key",
        Some(&seeded.access_token),
        &json!({"masterPasswordHash": seeded.password_hash.as_str()}),
    );
    let secret = field(&answer, "apiKey").as_str().unwrap().to_owned();
    ApiKey::new(&format!("user.{}", seeded.user_id), &secret).unwrap()
}

/// Turns on authenticator two-factor for `seeded` and returns its generator.
fn enable_totp(seeded: &Seeded) -> Totp {
    let token = Some(seeded.access_token.as_str());
    let hash = json!({"masterPasswordHash": seeded.password_hash.as_str()});
    let url = &seeded.url;
    let started = call_ok(url, Method::Post, "/api/two-factor/get-authenticator", token, &hash);
    let key = field(field(&started, "authenticator"), "key")
        .as_str()
        .unwrap_or_else(|| panic!("(get-authenticator): expected a key | received: {started}"))
        .to_owned();
    let totp = Totp::parse(&key).unwrap();
    let mut enable = hash.clone();
    enable["key"] = json!(key);
    enable["token"] = json!(totp.generate(now()).as_str());
    enable["userVerificationToken"] = field(&started, "userVerificationToken").clone();
    call_ok(url, Method::Post, "/api/two-factor/authenticator", token, &enable);
    totp
}

#[test]
fn api_key_login_unlocks_and_syncs() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    seeded.create_item(2, &json!({"name": "Note", "notes": "n", "secureNote": {"type": 0}}));
    let key = api_key_of(&seeded);

    let dir = TempDir::new();
    let mut account = seeded.open(&dir);
    let login = account.start_api_key_login(key).unwrap();
    assert_eq!(login.email(), seeded.email, "(key login): expected the account's email");
    assert_eq!(
        account.finish_api_key_login(&login, "wrong", KdfChange::RefuseWeaker).unwrap_err(),
        AccountError::Crypto(CryptoError::WrongPassword)
    );
    account.finish_api_key_login(&login, &seeded.password, KdfChange::RefuseWeaker).unwrap();
    assert_eq!(account.login_method(), Some(LoginMethod::ApiKey));
    assert_eq!(account.vault().unwrap().items().count(), 1);
    account.sync().unwrap();

    let refused = ApiKey::new(&format!("user.{}", seeded.user_id), "notthesecret").unwrap();
    assert_eq!(
        seeded.open(&TempDir::new()).start_api_key_login(refused).unwrap_err(),
        AccountError::Api(ApiError::WrongCredentials)
    );
}

#[test]
fn api_key_login_skips_the_second_step_of_a_totp_account() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    enable_totp(&seeded);
    let key = api_key_of(&seeded);

    let dir = TempDir::new();
    let mut account = seeded.open(&dir);
    let refused =
        account.login_with_password(&seeded.email, &seeded.password, None, KdfChange::RefuseWeaker);
    assert!(
        matches!(refused, Err(AccountError::Api(ApiError::TwoFactorRequired { .. }))),
        "(password login): expected the second step asked | received: {refused:?}"
    );
    account.login_with_api_key(key, &seeded.password, KdfChange::RefuseWeaker).unwrap();
    assert_eq!(
        account.status(),
        AccountStatus::Unlocked { email: seeded.email.clone(), login_required: false }
    );
    account.sync().unwrap();
}

#[test]
fn totp_two_factor_login_and_remember_token() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    let totp = enable_totp(&seeded);

    let dir = TempDir::new();
    let mut account = seeded.open(&dir);
    match account.login_with_password(
        &seeded.email,
        &seeded.password,
        None,
        KdfChange::RefuseWeaker,
    ) {
        Err(AccountError::Api(ApiError::TwoFactorRequired { providers, .. })) => {
            assert!(providers.contains(&TwoFactorProvider::Authenticator), "{providers:?}");
        }
        other => panic!("expected TwoFactorRequired | received: {other:?}"),
    }
    // The server refuses a code twice; wait for the next one after the enrolment code.
    std::thread::sleep(Duration::from_secs(u64::from(totp.seconds_remaining(now())) + 1));
    let code = SecondFactor::Code {
        provider: TwoFactorProvider::Authenticator,
        code: totp.generate(now()),
        remember: true,
    };
    account
        .login_with_password(&seeded.email, &seeded.password, Some(code), KdfChange::RefuseWeaker)
        .unwrap();
    account.lock();
    // The remember token stands in for the code now.
    account
        .login_with_password(&seeded.email, &seeded.password, None, KdfChange::RefuseWeaker)
        .unwrap();
    assert!(matches!(account.status(), AccountStatus::Unlocked { .. }));
}
