// SPDX-License-Identifier: GPL-3.0-or-later

//! Quick unlock against the scripted server, a fake provider and the memory token store:
//! what unlocks, what invalidates the envelope, and what leaves it alone.

use std::sync::atomic::{AtomicBool, Ordering};

use super::*;

const ENTRY: &str = quick_unlock::ENTRY;
const DAY: u64 = 24 * 60 * 60;

fn context() -> ProviderContext {
    ProviderContext::default()
}

fn limits() -> QuickUnlockLimits {
    QuickUnlockLimits::default()
}

/// A logged-in account that turned quick unlock on with `provider`, then locked.
fn enrolled<'a>(harness: &'a Harness, provider: &FakeQuickUnlockProvider) -> TestAccount<'a> {
    let mut account = harness.logged_in();
    account.enable_quick_unlock(PASSWORD, provider, &context()).unwrap();
    account.lock();
    account
}

fn quick_error(error: AccountError) -> QuickUnlockError {
    match error {
        AccountError::QuickUnlock(error) => error,
        other => panic!("(error): expected a quick unlock error | received: {other}"),
    }
}

fn stored_entry(harness: &Harness) -> Option<String> {
    harness.store.get(ENTRY).unwrap().map(|bytes| String::from_utf8(bytes.to_vec()).unwrap())
}

#[test]
fn a_quick_unlock_opens_the_vault_without_the_password_or_the_network() {
    let harness = Harness::new("qu-unlock");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    assert_eq!(account.status(), locked(false));
    assert_eq!(
        account.quick_unlock_status(&limits()).unwrap(),
        QuickUnlockStatus::Enrolled { created_at: NOW, unlocks: 0 }
    );
    let requests = harness.server.requests().len();

    let report = account
        .quick_unlock(&provider, &limits(), &ProviderContext { window: Some(9), ..context() })
        .unwrap();
    assert_eq!(report.warnings, [AccountWarning::KdfBelowRecommended { iterations: 5000 }]);
    assert_eq!(account.status(), unlocked(false));
    assert_eq!(
        account.vault().unwrap().reveal("ssh-1", SecretField::SshPrivateKey).unwrap().as_str(),
        "PRIVATE"
    );
    assert_eq!(harness.server.requests().len(), requests, "no request");
    assert_eq!((provider.enrols(), provider.derives()), (1, 1));
    assert_eq!(provider.last_window(), Some(9), "the context reaches the provider");
    assert!(stored_entry(&harness).is_some(), "the envelope stays for the next unlock");
}

#[test]
fn a_quick_unlock_opens_a_v2_account_too() {
    let harness = Harness::new_v2("qu-v2");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
    assert_eq!(account.status(), unlocked(false));
    assert_eq!(account.vault().unwrap().item("ssh-1").unwrap().name, "Deploy key");
}

#[test]
fn the_stored_envelope_holds_no_key_and_no_password() {
    let harness = Harness::new("qu-stored");
    let provider = FakeQuickUnlockProvider::new();
    drop(enrolled(&harness, &provider));
    let text = stored_entry(&harness).unwrap();
    assert!(text.starts_with("{\"v\":1,\"challenge\":\""), "{text}");
    assert!(text.contains(&format!("\"createdAt\":{NOW}")) && text.contains("\"unlocks\":0"));
    assert!(!text.contains(PASSWORD));
    let user_key = crate::crypto::encoding::b64_encode(harness.remote().user_key.material());
    assert!(!text.contains(&user_key), "the user key is not stored in the clear");
    assert!(
        harness.store.names().contains(&ENTRY.to_owned()),
        "(token store entries): expected {ENTRY} among {:?}",
        harness.store.names()
    );
}

#[test]
fn enabling_needs_the_right_password_and_asks_the_provider_only_after_it() {
    let harness = Harness::new("qu-enable-password");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    assert_eq!(
        account.enable_quick_unlock("wrong password", &provider, &context()).unwrap_err(),
        AccountError::Crypto(CryptoError::WrongPassword)
    );
    assert_eq!(provider.enrols(), 0, "the provider is not asked for a wrong password");
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(account.quick_unlock_status(&limits()).unwrap(), QuickUnlockStatus::NotEnrolled);
}

#[test]
fn enabling_works_locked_and_refuses_a_logged_out_account() {
    let harness = Harness::new("qu-enable-states");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.open();
    let error = account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(enable quick unlock): expected the account locked or unlocked | received: logged out"
    );
    drop(account);
    drop(harness.logged_in());
    let mut account = harness.open();
    assert_eq!(account.status(), locked(false));
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
    assert_eq!(account.status(), unlocked(false));
}

#[test]
fn enabling_again_replaces_the_envelope_and_restarts_its_age() {
    let harness = Harness::new("qu-reenrol");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let first = stored_entry(&harness).unwrap();
    harness.clock.advance(3 * DAY);
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    assert_ne!(stored_entry(&harness).unwrap(), first);
    assert_eq!(
        account.quick_unlock_status(&limits()).unwrap(),
        QuickUnlockStatus::Enrolled { created_at: NOW + 3 * DAY, unlocks: 0 }
    );
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
    assert_eq!((provider.enrols(), provider.forgets()), (2, 0));
}

#[test]
fn a_provider_that_fails_to_enrol_leaves_an_earlier_envelope_alone() {
    let harness = Harness::new("qu-enrol-fails");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let before = stored_entry(&harness).unwrap();
    provider.set_unavailable("Windows Hello is not set up");
    let error = account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap_err();
    assert_eq!(
        quick_error(error),
        QuickUnlockError::ProviderUnavailable { reason: "Windows Hello is not set up".into() }
    );
    assert_eq!(stored_entry(&harness).unwrap(), before);
}

#[test]
fn a_secret_shorter_than_the_minimum_is_refused_at_both_ends() {
    let harness = Harness::new("qu-short-secret");
    let provider = FakeQuickUnlockProvider::new();
    provider.set_secret_len(MIN_SECRET_LEN - 1);
    let mut account = harness.logged_in();
    let error = account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap_err();
    assert_eq!(
        quick_error(error),
        QuickUnlockError::ProviderFailed {
            reason: "a secret of 31 bytes, expected at least 32".into()
        }
    );
    assert_eq!(stored_entry(&harness), None);

    provider.set_secret_len(MIN_SECRET_LEN);
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    account.lock();
    provider.set_secret_len(MIN_SECRET_LEN - 1);
    let error = account.quick_unlock(&provider, &limits(), &context()).unwrap_err();
    assert!(
        matches!(quick_error(error), QuickUnlockError::ProviderFailed { .. }),
        "(short secret at unlock): expected the provider failure"
    );
    assert!(stored_entry(&harness).is_some(), "a provider fault keeps the envelope");
}

#[test]
fn a_quick_unlock_needs_a_locked_account_and_an_envelope() {
    let harness = Harness::new("qu-states");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    let error = account.quick_unlock(&provider, &limits(), &context()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(quick unlock): expected the account locked | received: unlocked"
    );
    assert_eq!(provider.derives(), 0, "an unlocked account does not prompt");

    account.lock();
    account.disable_quick_unlock(&provider).unwrap();
    let error = account.quick_unlock(&provider, &limits(), &context()).unwrap_err();
    assert_eq!(quick_error(error), QuickUnlockError::NotEnrolled);
    assert_eq!(provider.derives(), 0, "no envelope, no prompt");
    assert_eq!(account.status(), locked(false));
}

#[test]
fn a_cancelled_or_failed_prompt_keeps_the_envelope() {
    let harness = Harness::new("qu-keep");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let before = stored_entry(&harness).unwrap();
    for (failure, expected) in [
        (ProviderError::Cancelled, QuickUnlockError::Cancelled),
        (
            ProviderError::Unavailable { reason: "the sensor is busy".into() },
            QuickUnlockError::ProviderUnavailable { reason: "the sensor is busy".into() },
        ),
        (
            ProviderError::Failed { reason: "the TPM timed out".into() },
            QuickUnlockError::ProviderFailed { reason: "the TPM timed out".into() },
        ),
    ] {
        provider.fail_next_derive(failure);
        let error = account.quick_unlock(&provider, &limits(), &context()).unwrap_err();
        assert_eq!(quick_error(error), expected);
        assert_eq!(account.status(), locked(false));
        assert_eq!(stored_entry(&harness).unwrap(), before, "(envelope after {expected})");
    }
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
    assert_eq!(account.status(), unlocked(false));
}

#[test]
fn a_lost_system_credential_deletes_the_envelope() {
    let harness = Harness::new("qu-credential-gone");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    provider.lose_credential();
    let error = quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert!(
        matches!(&error, QuickUnlockError::Invalidated { reason } if reason.starts_with("the system credential is gone")),
        "(lost credential): expected an invalidation | received: {error}"
    );
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(account.status(), locked(false));
    // The master password still works.
    account.unlock(PASSWORD).unwrap();
}

#[test]
fn a_credential_replaced_by_a_new_enrolment_cannot_open_the_old_envelope() {
    let harness = Harness::new("qu-credential-replaced");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    // Hello was reset and enrolled again elsewhere: another credential, same name.
    provider.enrol(&[1; CHALLENGE_LEN], &context()).unwrap();
    let error = quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert!(matches!(error, QuickUnlockError::Invalidated { .. }), "{error}");
    assert_eq!(stored_entry(&harness), None);
}

#[test]
fn an_envelope_older_than_the_age_limit_is_deleted_without_asking_the_provider() {
    let harness = Harness::new("qu-expired");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    harness.clock.advance(14 * DAY);
    assert_eq!(
        account.quick_unlock_status(&limits()).unwrap(),
        QuickUnlockStatus::Enrolled { created_at: NOW, unlocks: 0 },
        "the limit day itself is allowed"
    );
    harness.clock.advance(1);
    assert_eq!(
        account.quick_unlock_status(&limits()).unwrap(),
        QuickUnlockStatus::Unusable {
            reason: "an envelope 1209601 seconds past the master password, the limit is 1209600"
                .into()
        }
    );
    let error = quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert_eq!(
        error.to_string(),
        "(quick unlock): expected a usable envelope | received: an envelope 1209601 seconds \
         past the master password, the limit is 1209600; it was deleted, unlock with the \
         master password"
    );
    assert_eq!(provider.derives(), 0, "an expired envelope does not prompt");
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(account.status(), locked(false));
    assert_eq!(account.quick_unlock_status(&limits()).unwrap(), QuickUnlockStatus::NotEnrolled);
}

#[test]
fn the_caller_sets_the_age_limit() {
    let harness = Harness::new("qu-custom-age");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    harness.clock.advance(2 * DAY);
    let strict = QuickUnlockLimits { max_age_seconds: DAY, ..limits() };
    assert!(matches!(
        quick_error(account.quick_unlock(&provider, &strict, &context()).unwrap_err()),
        QuickUnlockError::Invalidated { .. }
    ));
    // A caller that allows a month would have kept it, but the envelope is gone now.
    assert_eq!(stored_entry(&harness), None);
}

#[test]
fn a_clock_set_back_does_not_stretch_the_age_limit() {
    let harness = Harness::new("qu-future");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    // An envelope made by a clock a day ahead of this one.
    harness.clock.advance(DAY);
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    account.lock();
    let behind = ManualClock::new(NOW);
    let mut later = Account::open(
        Arc::clone(&harness.server),
        ServerUrl::parse(BASE).unwrap(),
        &harness.dir.0,
        &harness.store,
        &behind,
        HashRng::new(7),
    )
    .unwrap();
    let error = quick_error(later.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert!(
        matches!(&error, QuickUnlockError::Invalidated { reason } if reason.contains("ahead of the clock")),
        "(future-dated envelope): expected an invalidation | received: {error}"
    );
    assert_eq!(stored_entry(&harness), None);
}

#[test]
fn an_envelope_edited_to_look_younger_does_not_open() {
    let harness = Harness::new("qu-edited-age");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    harness.clock.advance(10 * DAY);
    let edited = stored_entry(&harness)
        .unwrap()
        .replace(&format!("\"createdAt\":{NOW}"), &format!("\"createdAt\":{}", NOW + 9 * DAY));
    harness.store.set(ENTRY, edited.as_bytes()).unwrap();
    let error = quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert!(
        matches!(&error, QuickUnlockError::Invalidated { reason } if reason.starts_with("the envelope did not open")),
        "(edited age): expected the envelope to fail to open | received: {error}"
    );
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(account.status(), locked(false));
}

#[test]
fn unreadable_and_foreign_envelopes_are_deleted() {
    let harness = Harness::new("qu-unreadable");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    for (stored, reason) in
        [("not json", "an unreadable envelope"), ("{\"v\":2}", "an unreadable envelope")]
    {
        harness.store.set(ENTRY, stored.as_bytes()).unwrap();
        let error =
            quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
        assert!(
            matches!(&error, QuickUnlockError::Invalidated { reason: got } if got.starts_with(reason)),
            "({stored}): expected an invalidation naming {reason} | received: {error}"
        );
        assert_eq!(stored_entry(&harness), None);
    }
    assert_eq!(provider.derives(), 0);
}

#[test]
fn an_unreadable_token_store_is_an_error_that_keeps_whatever_is_there() {
    let harness = Harness::new("qu-store-read");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let failing = FailingTokenStore::new(&harness.store, &[ENTRY]);
    let mut other = Account::open(
        Arc::clone(&harness.server),
        ServerUrl::parse(BASE).unwrap(),
        &harness.dir.0,
        &failing,
        &harness.clock,
        HashRng::new(7),
    )
    .unwrap();
    let error = other.quick_unlock(&provider, &limits(), &context()).unwrap_err();
    assert!(matches!(error, AccountError::TokenStore(_)), "{error}");
    assert!(other.quick_unlock_status(&limits()).is_err());
    assert!(stored_entry(&harness).is_some(), "a read failure deletes nothing");
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
}

#[test]
fn a_master_password_change_invalidates_the_envelope() {
    // The change arrives as a new wrapped user key and, with real servers, a new security
    // stamp; here the key is re-wrapped under another KDF, which a sync accepts as an
    // upgrade and the binding notices on its own.
    let harness = Harness::new("qu-kdf-change");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    harness.remote.borrow_mut().set_iterations(600_000);
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    assert_eq!(account.sync().unwrap().warnings, [AccountWarning::KdfChanged]);
    account.lock();
    let error = quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert!(
        matches!(&error, QuickUnlockError::Invalidated { reason } if reason.starts_with("the envelope did not open")),
        "(KDF change): expected the binding to refuse the envelope | received: {error}"
    );
    assert_eq!(stored_entry(&harness), None);
    account.unlock(PASSWORD).unwrap();
}

#[test]
fn a_changed_salt_or_user_id_in_the_cache_invalidates_the_envelope() {
    let harness = Harness::new("qu-binding");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let cache = CacheDir::open(&harness.dir.0).unwrap();
    let mut index = cache.load().unwrap().0;
    index.salt = "another@example.com".into();
    cache.store_index(&index).unwrap();
    let error = quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert!(matches!(error, QuickUnlockError::Invalidated { .. }), "{error}");
    assert_eq!(stored_entry(&harness), None);
}

#[test]
fn a_user_key_that_does_not_open_the_account_keys_deletes_the_envelope() {
    let harness = Harness::new("qu-wrong-key");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    // The account keys are not part of the binding: a cache whose keys no longer fit the
    // user key has to be caught where the keys open.
    let cache = CacheDir::open(&harness.dir.0).unwrap();
    let mut index = cache.load().unwrap().0;
    index.account_keys.security_state = Some("unexpected".into());
    cache.store_index(&index).unwrap();
    let error = quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err());
    assert!(
        matches!(&error, QuickUnlockError::Invalidated { reason } if reason.starts_with("the account keys did not open")),
        "(account keys): expected an invalidation | received: {error}"
    );
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(account.status(), locked(false));
}

#[test]
fn a_security_stamp_change_deletes_the_envelope() {
    let harness = Harness::new("qu-stamp");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = harness.logged_in();
    account.enable_quick_unlock(PASSWORD, &provider, &context()).unwrap();
    harness.remote.borrow_mut().security_stamp = "stamp-2".into();
    harness.server.expect(Method::Get, SYNC, 200, &harness.remote().sync());
    assert!(matches!(account.sync(), Err(AccountError::LoginRequired { .. })));
    assert_eq!(account.status(), locked(true));
    assert_eq!(stored_entry(&harness), None, "the session end takes the envelope along");
    assert_eq!(
        quick_error(account.quick_unlock(&provider, &limits(), &context()).unwrap_err()),
        QuickUnlockError::NotEnrolled
    );
}

#[test]
fn a_logout_deletes_the_envelope() {
    let harness = Harness::new("qu-logout");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    assert!(stored_entry(&harness).is_some());
    account.logout().unwrap();
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(account.status(), AccountStatus::LoggedOut { reason: None });
    assert_eq!(account.quick_unlock_status(&limits()).unwrap(), QuickUnlockStatus::NotEnrolled);
}

#[test]
fn disabling_deletes_the_envelope_and_the_system_credential() {
    let harness = Harness::new("qu-disable");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    account.disable_quick_unlock(&provider).unwrap();
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(provider.forgets(), 1);
    assert_eq!(account.quick_unlock_status(&limits()).unwrap(), QuickUnlockStatus::NotEnrolled);
    // Turning it off twice is not an error.
    account.disable_quick_unlock(&provider).unwrap();
    // The password is untouched.
    account.unlock(PASSWORD).unwrap();
}

#[test]
fn the_unlock_limit_counts_each_quick_unlock_and_then_refuses() {
    let harness = Harness::new("qu-count");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let counted = QuickUnlockLimits { max_unlocks: Some(2), ..limits() };
    for used in 1..=2 {
        account.quick_unlock(&provider, &counted, &context()).unwrap();
        account.lock();
        assert_eq!(
            account.quick_unlock_status(&limits()).unwrap(),
            QuickUnlockStatus::Enrolled { created_at: NOW, unlocks: used },
            "(unlock count after {used} unlocks)"
        );
    }
    let error = quick_error(account.quick_unlock(&provider, &counted, &context()).unwrap_err());
    assert_eq!(
        error,
        QuickUnlockError::Invalidated { reason: "2 quick unlocks used, the limit is 2".into() }
    );
    assert_eq!(stored_entry(&harness), None);
    assert_eq!(provider.derives(), 2, "the refused unlock did not prompt");
}

#[test]
fn without_an_unlock_limit_the_stored_envelope_is_not_rewritten() {
    let harness = Harness::new("qu-no-count");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let before = stored_entry(&harness).unwrap();
    for _ in 0..3 {
        account.quick_unlock(&provider, &limits(), &context()).unwrap();
        account.lock();
    }
    assert_eq!(stored_entry(&harness).unwrap(), before, "no write per unlock");
}

/// A token store whose writes of one entry can be turned off, to see a failed count write.
struct WriteGate<'a> {
    inner: &'a MemoryTokenStore,
    refuse: AtomicBool,
}

impl TokenStore for WriteGate<'_> {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, TokenStoreError> {
        self.inner.get(name)
    }

    fn set(&self, name: &str, value: &[u8]) -> Result<(), TokenStoreError> {
        if name == ENTRY && self.refuse.load(Ordering::SeqCst) {
            return Err(TokenStoreError {
                detail: "injected write failure of quick-unlock".into(),
            });
        }
        self.inner.set(name, value)
    }

    fn delete(&self, name: &str) -> Result<(), TokenStoreError> {
        self.inner.delete(name)
    }
}

#[test]
fn a_count_that_cannot_be_written_stops_the_unlock() {
    let harness = Harness::new("qu-count-write");
    let provider = FakeQuickUnlockProvider::new();
    drop(enrolled(&harness, &provider));
    let gate = WriteGate { inner: &harness.store, refuse: AtomicBool::new(true) };
    let mut account = Account::open(
        Arc::clone(&harness.server),
        ServerUrl::parse(BASE).unwrap(),
        &harness.dir.0,
        &gate,
        &harness.clock,
        HashRng::new(7),
    )
    .unwrap();
    let counted = QuickUnlockLimits { max_unlocks: Some(5), ..limits() };
    let before = stored_entry(&harness).unwrap();
    let error = account.quick_unlock(&provider, &counted, &context()).unwrap_err();
    assert_eq!(
        error,
        AccountError::TokenStore(TokenStoreError {
            detail: "injected write failure of quick-unlock".into()
        })
    );
    assert_eq!(account.status(), locked(false), "an unlock that cannot be counted does not happen");
    assert_eq!(stored_entry(&harness).unwrap(), before);

    gate.refuse.store(false, Ordering::SeqCst);
    account.quick_unlock(&provider, &counted, &context()).unwrap();
    assert_eq!(account.status(), unlocked(false));
}

#[test]
fn a_quick_unlock_and_a_password_unlock_end_in_the_same_state() {
    let harness = Harness::new("qu-same-state");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
    let by_quick = (
        account.status(),
        account.ssh_keys(),
        account.vault().unwrap().item("ssh-1").unwrap().name.clone(),
    );
    account.lock();
    account.unlock(PASSWORD).unwrap();
    assert_eq!(
        (
            account.status(),
            account.ssh_keys(),
            account.vault().unwrap().item("ssh-1").unwrap().name.clone()
        ),
        by_quick
    );
}

#[test]
fn a_quick_unlock_gives_the_same_vault_key_list_as_the_vault_not_the_index() {
    // As for a password unlock: the cleartext index is edited, the unlocked list is the
    // decrypted vault's.
    let harness = Harness::new("qu-index-edit");
    let provider = FakeQuickUnlockProvider::new();
    let mut account = enrolled(&harness, &provider);
    let cache = CacheDir::open(&harness.dir.0).unwrap();
    let mut index = cache.load().unwrap().0;
    index.ssh_keys[0].name = "Edited".into();
    cache.store_index(&index).unwrap();
    account.quick_unlock(&provider, &limits(), &context()).unwrap();
    let names: Vec<String> = account.ssh_keys().into_iter().map(|key| key.name).collect();
    assert_eq!(names, ["Deploy key"]);
}

#[test]
fn the_account_error_of_a_quick_unlock_prints_as_the_quick_unlock_error() {
    let error = AccountError::from(QuickUnlockError::Cancelled);
    assert_eq!(error.to_string(), QuickUnlockError::Cancelled.to_string());
    assert_eq!(error, AccountError::QuickUnlock(QuickUnlockError::Cancelled));
}
