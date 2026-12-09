// SPDX-License-Identifier: GPL-3.0-or-later

//! Owner-only key files for tests.

use std::path::{Path, PathBuf};

/// A directory of owner-only key files for one test, removed when it is dropped: the
/// reader refuses a key file other users can read, and a checkout's files often are.
pub(crate) struct OwnerOnlyKeys(PathBuf);

impl OwnerOnlyKeys {
    /// A fresh directory, named after `test` so parallel tests do not share one.
    pub(crate) fn new(test: &str) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "chaveiro-gui-keys-{test}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        Self(directory)
    }

    /// An owner-only copy of the key fixture `name` of `chaveiro-ssh`.
    pub(crate) fn fixture(&self, name: &str) -> String {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../chaveiro-ssh/tests/fixtures");
        self.write(name, &std::fs::read(fixture.join(name)).unwrap())
    }

    /// An owner-only file `name` holding `content`.
    pub(crate) fn write(&self, name: &str, content: &[u8]) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path.display().to_string()
    }
}

impl Drop for OwnerOnlyKeys {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_directory_holds_owner_only_copies_and_goes_when_dropped() {
        let keys = OwnerOnlyKeys::new("self-test");
        let path = keys.fixture("id_ed25519.pub");
        assert!(std::fs::read_to_string(&path).unwrap().starts_with("ssh-ed25519 "));
        let directory = keys.0.clone();
        drop(keys);
        assert!(!directory.exists(), "(dropped): expected {} removed", directory.display());
    }
}
