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

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chaveiro_core::policy::{Gate, OriginRule, PromptMode};
use chaveiro_vault::account::{
    Account, AccountError, AccountStatus, AccountWarning, KdfChange, LoginMethod, MemoryTokenStore,
    SystemClock, SystemRng, VaultWrite, system_rng,
};
use chaveiro_vault::api::{
    ApiError, ApiKey, Method, SecondFactor, ServerUrl, TwoFactorProvider, UreqTransport,
};
use chaveiro_vault::crypto::CryptoError;
use chaveiro_vault::crypto::cipher::decrypt_field;
use chaveiro_vault::crypto::keys::SymmetricKey;
use chaveiro_vault::crypto::totp::Totp;
use chaveiro_vault::model::{
    CustomField, CustomValue, FieldKind, ItemFormat, ItemType, LoginItem, LoginUri, Readability,
    SecretField, UriMatch,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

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

/// Logs `seeded` in on a fresh device in `dir`.
fn fresh_login(seeded: &Seeded, dir: &TempDir) -> LiveAccount {
    let mut account = seeded.open(dir);
    account
        .login_with_password(&seeded.email, &seeded.password, None, KdfChange::RefuseWeaker)
        .unwrap();
    account
}

/// Decrypts the EncString at `value` with `key`, outside the vault model.
fn open_text(key: &SymmetricKey, value: &Value) -> String {
    let text =
        value.as_str().unwrap_or_else(|| panic!("expected an EncString | received: {value}"));
    assert!(text.starts_with("2."), "(field): expected a type 2 EncString | received: {text}");
    decrypt_field(key, text).unwrap().to_string()
}

fn written_login(folder: &str) -> LoginItem {
    LoginItem {
        name: "Written by chaveiro".into(),
        notes: Some(Zeroizing::new("written notes".into())),
        username: Some("writer-user".into()),
        password: Some(Zeroizing::new("written-password".into())),
        totp: Some(Zeroizing::new(TOTP_SEED.into())),
        uris: vec![LoginUri {
            uri: "https://written.example".into(),
            match_type: Some(UriMatch::Host),
        }],
        fields: vec![
            CustomField {
                name: "pin".into(),
                value: CustomValue::Hidden(Zeroizing::new("9876".into())),
            },
            CustomField { name: "note".into(), value: CustomValue::Text("plain".into()) },
            CustomField { name: "admin".into(), value: CustomValue::Boolean(true) },
        ],
        favorite: true,
        folder_id: Some(folder.to_owned()),
    }
}

#[test]
fn login_items_written_by_chaveiro_round_trip_through_the_server() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    let folder = seeded.create_folder("Work");
    let dir = TempDir::new();
    let mut account = fresh_login(&seeded, &dir);

    // Create.
    let item = written_login(&folder);
    let created = account.write(VaultWrite::CreateLogin(&item)).unwrap();
    created.synced.as_ref().unwrap();
    let id = created.item_id;
    assert_eq!(account.vault().unwrap().item(&id).unwrap().name, "Written by chaveiro");

    // The server's copy has the shape the official clients write: an item key wrapped by
    // the user key, every text a type 2 EncString under the item key, URI checksums.
    let stored = seeded.cipher(&id);
    assert_eq!(field(&stored, "type"), 1);
    assert_eq!(field(&stored, "folderId"), folder.as_str());
    assert_eq!(field(&stored, "favorite"), true);
    assert!(field(&stored, "organizationId").is_null());
    let wrapped = field(&stored, "key").as_str().unwrap().parse().unwrap();
    let item_key = SymmetricKey::unwrap_with(&seeded.user_key, &wrapped).unwrap();
    assert_eq!(open_text(&item_key, field(&stored, "name")), "Written by chaveiro");
    assert_eq!(open_text(&item_key, field(&stored, "notes")), "written notes");
    let login = field(&stored, "login");
    assert_eq!(open_text(&item_key, field(login, "username")), "writer-user");
    assert_eq!(open_text(&item_key, field(login, "password")), "written-password");
    assert_eq!(open_text(&item_key, field(login, "totp")), TOTP_SEED);
    let uri = &field(login, "uris")[0];
    assert_eq!(open_text(&item_key, field(uri, "uri")), "https://written.example");
    assert_eq!(field(uri, "match"), 1);
    let checksum = STANDARD.encode(Sha256::digest(b"https://written.example"));
    assert_eq!(open_text(&item_key, field(uri, "uriChecksum")), checksum);
    let fields = field(&stored, "fields").as_array().unwrap();
    let kinds: Vec<i64> = fields.iter().map(|f| field(f, "type").as_i64().unwrap()).collect();
    assert_eq!(kinds, [1, 0, 2]);
    assert_eq!(open_text(&item_key, field(&fields[0], "value")), "9876");
    assert_eq!(open_text(&item_key, field(&fields[2], "value")), "true");
    assert!(
        decrypt_field(&seeded.user_key, field(&stored, "name").as_str().unwrap()).is_err(),
        "(name): expected it under the item key, not the user key"
    );

    // Read back on another device after a fresh login.
    let other_dir = TempDir::new();
    let other = fresh_login(&seeded, &other_dir);
    let vault = other.vault().unwrap();
    let summary = vault.item(&id).unwrap();
    assert_eq!(summary.readability, Readability::Full);
    assert_eq!(
        (summary.name.as_str(), summary.subtitle.as_deref()),
        ("Written by chaveiro", Some("writer-user"))
    );
    assert_eq!(summary.uris, ["https://written.example"]);
    assert_eq!(summary.folder_id.as_deref(), Some(folder.as_str()));
    assert!(summary.favorite && summary.has_password && summary.has_totp);
    let kinds: Vec<FieldKind> = summary.fields.iter().map(|f| f.kind).collect();
    assert_eq!(kinds, [FieldKind::Hidden, FieldKind::Text, FieldKind::Boolean]);
    let reveal = |field: SecretField| vault.reveal(&id, field).unwrap().as_str().to_owned();
    assert_eq!(reveal(SecretField::Password), "written-password");
    assert_eq!(reveal(SecretField::Notes), "written notes");
    assert_eq!(reveal(SecretField::Totp), TOTP_SEED);
    assert_eq!(reveal(SecretField::CustomField(0)), "9876");

    // Update: the server takes the item's revision date, and the item key stays.
    std::thread::sleep(Duration::from_millis(2100));
    let changed = LoginItem {
        name: "Renamed".into(),
        password: Some(Zeroizing::new("changed-password".into())),
        ..written_login(&folder)
    };
    let updated = account.write(VaultWrite::UpdateLogin { id: &id, item: &changed }).unwrap();
    updated.synced.as_ref().unwrap();
    let stored_after = seeded.cipher(&id);
    assert_eq!(field(&stored_after, "key"), field(&stored, "key"));
    assert_ne!(field(&stored_after, "revisionDate"), field(&stored, "revisionDate"));
    assert_eq!(open_text(&item_key, field(&stored_after, "name")), "Renamed");
    // The old password went to the history, as an official client records it; the hidden
    // field kept its value, so it adds nothing.
    let history = field(&stored_after, "passwordHistory").as_array().unwrap();
    assert_eq!(history.len(), 1, "(password history): expected one entry | received: {history:?}");
    assert_eq!(open_text(&item_key, field(&history[0], "password")), "written-password");
    assert!(field(&history[0], "lastUsedDate").is_string());
    assert!(field(field(&stored_after, "login"), "passwordRevisionDate").is_string());
    let reread = fresh_login(&seeded, &TempDir::new());
    assert_eq!(reread.vault().unwrap().item(&id).unwrap().name, "Renamed");
    assert_eq!(
        reread.vault().unwrap().reveal(&id, SecretField::Password).unwrap().as_str(),
        "changed-password"
    );
    assert_eq!(reread.vault().unwrap().item(&id).unwrap().readability, Readability::Full);

    // The other device still holds the first revision: its update is refused, and the
    // server keeps the newer one.
    let mut stale = other;
    let late = LoginItem { name: "Late edit".into(), ..written_login(&folder) };
    assert_eq!(
        stale.write(VaultWrite::UpdateLogin { id: &id, item: &late }).unwrap_err(),
        AccountError::WriteConflict { id: id.clone() }
    );
    assert_eq!(open_text(&item_key, field(&seeded.cipher(&id), "name")), "Renamed");

    // Trash: the soft delete, visible to a fresh login as deleted.
    let trashed = account.write(VaultWrite::Trash { id: &id }).unwrap();
    trashed.synced.as_ref().unwrap();
    assert!(account.vault().unwrap().item(&id).unwrap().deleted);
    assert!(!field(&seeded.cipher(&id), "deletedDate").is_null());
    let after_trash = fresh_login(&seeded, &TempDir::new());
    assert!(after_trash.vault().unwrap().item(&id).unwrap().deleted);

    // The cache holds the synced state: an offline unlock sees the trashed item.
    account.lock();
    account.unlock(&seeded.password).unwrap();
    assert!(account.vault().unwrap().item(&id).unwrap().deleted);
}
