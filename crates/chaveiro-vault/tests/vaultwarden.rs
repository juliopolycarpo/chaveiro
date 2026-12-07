// SPDX-License-Identifier: GPL-3.0-or-later

//! End-to-end tests against a real Vaultwarden. They run only when
//! `CHAVEIRO_TEST_VAULTWARDEN_URL` is set (see `tests/vaultwarden/README.md`) and print a
//! note otherwise. Each test registers a random account with client-side key generation
//! and creates its own items, so any empty or shared server works.

// The seeding helpers are test code outside `#[test]` functions, where the workspace's
// in-test allowances do not reach.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test setup: a failure should stop the test with its message"
)]

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chaveiro_core::policy::{Gate, OriginRule, PromptMode};
use chaveiro_vault::account::{
    Account, AccountError, AccountStatus, AccountWarning, KdfChange, MemoryTokenStore, SystemClock,
    SystemRng, system_rng,
};
use chaveiro_vault::api::{
    ApiClient, ApiError, Device, DeviceType, HttpRequest, HttpTransport, Method, SecondFactor,
    ServerUrl, TwoFactorProvider, UreqTransport,
};
use chaveiro_vault::crypto::cipher::encrypt_field;
use chaveiro_vault::crypto::kdf::{Kdf, MasterKey};
use chaveiro_vault::crypto::keys::SymmetricKey;
use chaveiro_vault::crypto::totp::Totp;
use chaveiro_vault::crypto::{ContentFormat, CryptoError, EncString};
use chaveiro_vault::model::{FieldKind, ItemFormat, ItemType, Readability, SecretField};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const ITERATIONS: u32 = 100_000;
const TOTP_SEED: &str = "JBSWY3DPEHPK3PXP";
// A made-up Ed25519 public key with the real blob layout; the server stores it as text.
const SSH_PUBLIC_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMlVkXwN8YFfq+GJ5d3iGjc5dFTKDtTKSI3ef9wEj9rS chaveiro-test";
const SSH_FINGERPRINT: &str = "SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8";
const SSH_PRIVATE_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nnot a real key, stored and returned as text\n-----END OPENSSH PRIVATE KEY-----\n";

type LiveAccount = Account<UreqTransport, MemoryTokenStore, SystemClock, SystemRng>;

/// The server under test, or `None` with a note when the variable is unset.
fn server_url() -> Option<String> {
    match std::env::var("CHAVEIRO_TEST_VAULTWARDEN_URL") {
        Ok(url) if !url.trim().is_empty() => Some(url.trim().trim_end_matches('/').to_owned()),
        _ => {
            eprintln!(
                "skipped: set CHAVEIRO_TEST_VAULTWARDEN_URL (see crates/chaveiro-vault/tests/vaultwarden/README.md)"
            );
            None
        }
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).unwrap();
    buffer.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One RSA key pair for every account the tests register: (PKCS#8 DER, SPKI base64).
/// Generating it once keeps the tests fast; sharing it between test accounts is harmless.
fn rsa_key() -> &'static (Vec<u8>, String) {
    static KEY: OnceLock<(Vec<u8>, String)> = OnceLock::new();
    KEY.get_or_init(|| {
        let key = rsa::PrivateKey::new(&mut system_rng(), 2048).unwrap();
        let private = key.to_pkcs8_der().unwrap().as_bytes().to_vec();
        let public = STANDARD.encode(key.to_public_key().to_public_key_der().unwrap().as_bytes());
        (private, public)
    })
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

/// A registered account, with what the seeding calls need.
struct Seeded {
    url: String,
    email: String,
    password: String,
    user_id: String,
    user_key: SymmetricKey,
    password_hash: Zeroizing<String>,
    access_token: Zeroizing<String>,
}

/// Sends one JSON request and returns status and parsed body (`null` when empty).
fn call(
    url: &str,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut headers = vec![
        ("Content-Type", Zeroizing::new("application/json".to_owned())),
        ("Accept", Zeroizing::new("application/json".to_owned())),
    ];
    if let Some(token) = token {
        headers.push(("Authorization", Zeroizing::new(format!("Bearer {token}"))));
    }
    let request = HttpRequest {
        method,
        url: format!("{url}{path}"),
        headers,
        body: Zeroizing::new(body.map(|body| body.to_string().into_bytes()).unwrap_or_default()),
        response_limit: 1 << 20,
    };
    let response = UreqTransport::new().send(request).unwrap();
    let value = if response.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&response.body)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&response.body).into_owned()))
    };
    (response.status, value)
}

fn call_ok(url: &str, method: Method, path: &str, token: Option<&str>, body: &Value) -> Value {
    let (status, value) = call(url, method, path, token, Some(body));
    assert!(
        (200..300).contains(&status),
        "({} {path}): expected 2xx | received: {status} {value}",
        method.as_str()
    );
    value
}

/// Reads `key` from a JSON object in either casing.
fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    let mut pascal = key.to_owned();
    if let Some(first) = pascal.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    value.get(key).or_else(|| value.get(&pascal)).unwrap_or(&Value::Null)
}

fn test_device() -> Device {
    Device {
        identifier: format!(
            "{}-{}-4{}-8{}-{}",
            random_hex(4),
            random_hex(2),
            &random_hex(2)[1..],
            &random_hex(2)[1..],
            random_hex(6)
        ),
        name: "chaveiro integration test".into(),
        device_type: DeviceType::current(),
    }
}

/// Registers a random account with PBKDF2 at [`ITERATIONS`] and logs it in for seeding.
fn register(url: &str) -> Seeded {
    let email = format!("chaveiro-{}@example.com", random_hex(6));
    let password = format!("pw-{}", random_hex(12));
    let kdf = Kdf::Pbkdf2 { iterations: ITERATIONS };
    let master_key = MasterKey::derive(&password, &email, &kdf).unwrap();
    let password_hash = master_key.server_password_hash(&password);
    let mut rng = system_rng();
    let user_key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
    let wrapped_user_key = user_key.wrap_with(&master_key.stretch(), &mut rng).unwrap().to_string();
    let (private_der, public_b64) = rsa_key();
    let encrypted_private_key =
        EncString::encrypt(&user_key, private_der, ContentFormat::OctetStream, &mut rng)
            .unwrap()
            .to_string();

    let (status, token) = call(
        url,
        Method::Post,
        "/identity/accounts/register/send-verification-email",
        None,
        Some(&json!({"email": email, "name": "chaveiro test", "receiveMarketingEmails": false})),
    );
    assert!(
        (200..300).contains(&status),
        "(send-verification-email): expected 2xx | received: {status} {token}"
    );
    let kdf_json =
        json!({"kdfType": 0, "iterations": ITERATIONS, "memory": null, "parallelism": null});
    let keys = json!({"publicKey": public_b64, "encryptedPrivateKey": encrypted_private_key});
    // The current registration shape. Mixing in the older flat fields makes Vaultwarden
    // answer 422, as some of them are aliases of each other.
    let body = json!({
        "email": email,
        "emailVerificationToken": token.as_str().unwrap_or_default(),
        "masterPasswordAuthentication": {"kdf": kdf_json, "salt": email, "masterPasswordAuthenticationHash": password_hash.as_str()},
        "masterPasswordUnlock": {"kdf": kdf_json, "salt": email, "masterKeyWrappedUserKey": wrapped_user_key},
        "userAsymmetricKeys": keys,
    });
    call_ok(url, Method::Post, "/identity/accounts/register/finish", None, &body);

    let client =
        ApiClient::new(UreqTransport::new(), ServerUrl::parse(url).unwrap(), test_device());
    let tokens = client.login_with_password(&email, &password_hash, None).unwrap();
    let profile = call_ok(
        url,
        Method::Get,
        "/api/accounts/profile",
        Some(&tokens.access_token),
        &Value::Null,
    );
    let user_id = field(&profile, "id").as_str().unwrap().to_owned();
    Seeded {
        url: url.to_owned(),
        email,
        password,
        user_id,
        user_key,
        password_hash,
        access_token: tokens.access_token,
    }
}

impl Seeded {
    /// Creates a personal item: `secret` (name, notes, fields, type object) in plaintext,
    /// every string encrypted under the user key.
    fn create_item(&self, item_type: i64, secret: &Value) -> String {
        let mut rng = system_rng();
        let mut body = encrypt_strings(secret, &self.user_key, &mut rng);
        let object = body.as_object_mut().unwrap();
        object.insert("type".into(), json!(item_type));
        object.insert("favorite".into(), json!(false));
        object.insert("reprompt".into(), json!(0));
        object.insert("folderId".into(), Value::Null);
        object.insert("organizationId".into(), Value::Null);
        object.insert("encryptedFor".into(), json!(self.user_id));
        let created =
            call_ok(&self.url, Method::Post, "/api/ciphers", Some(&self.access_token), &body);
        field(&created, "id").as_str().unwrap().to_owned()
    }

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

fn encrypt_strings(template: &Value, key: &SymmetricKey, rng: &mut SystemRng) -> Value {
    match template {
        Value::String(text) => Value::String(encrypt_field(key, text, rng).unwrap()),
        Value::Array(items) => {
            Value::Array(items.iter().map(|item| encrypt_strings(item, key, rng)).collect())
        }
        Value::Object(entries) => Value::Object(
            entries
                .iter()
                .map(|(name, item)| (name.clone(), encrypt_strings(item, key, rng)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn hidden(name: &str, value: &str) -> Value {
    json!({"type": 1, "name": name, "value": value, "linkedId": null})
}

fn text(name: &str, value: &str) -> Value {
    json!({"type": 0, "name": name, "value": value, "linkedId": null})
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

#[test]
fn api_key_login_unlocks_and_syncs() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    seeded.create_item(2, &json!({"name": "Note", "notes": "n", "secureNote": {"type": 0}}));
    let answer = call_ok(
        &url,
        Method::Post,
        "/api/accounts/api-key",
        Some(&seeded.access_token),
        &json!({"masterPasswordHash": seeded.password_hash.as_str()}),
    );
    let secret = field(&answer, "apiKey").as_str().unwrap().to_owned();
    let client_id = format!("user.{}", seeded.user_id);

    let dir = TempDir::new();
    let mut account = seeded.open(&dir);
    assert_eq!(
        account
            .login_with_api_key(&client_id, &secret, "wrong", KdfChange::RefuseWeaker)
            .unwrap_err(),
        AccountError::Crypto(CryptoError::WrongPassword)
    );
    account
        .login_with_api_key(&client_id, &secret, &seeded.password, KdfChange::RefuseWeaker)
        .unwrap();
    assert_eq!(account.vault().unwrap().items().count(), 1);
    account.sync().unwrap();
}

#[test]
fn totp_two_factor_login_and_remember_token() {
    let Some(url) = server_url() else { return };
    let seeded = register(&url);
    let token = Some(seeded.access_token.as_str());
    let hash = json!({"masterPasswordHash": seeded.password_hash.as_str()});
    let started = call_ok(&url, Method::Post, "/api/two-factor/get-authenticator", token, &hash);
    let key = field(field(&started, "authenticator"), "key")
        .as_str()
        .unwrap_or_else(|| panic!("(get-authenticator): expected a key | received: {started}"))
        .to_owned();
    let totp = Totp::parse(&key).unwrap();
    let mut enable = hash.clone();
    enable["key"] = json!(key);
    enable["token"] = json!(totp.generate(now()).as_str());
    enable["userVerificationToken"] = field(&started, "userVerificationToken").clone();
    call_ok(&url, Method::Post, "/api/two-factor/authenticator", token, &enable);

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
