// SPDX-License-Identifier: GPL-3.0-or-later

//! Short-lived grants behind "allow this process for 30 s".
//!
//! One approval often stands for a run of requests: `git rebase` signs every commit with a
//! fresh `ssh-keygen`, and a deploy script logs in to ten hosts. A grant lets the rest of
//! the run through without a dialog each, scoped to the key, the origin and the process
//! family that was approved.

use std::time::{Duration, Instant};

use crate::policy::Origin;

/// A process, identified so that a recycled process id is not mistaken for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessIdentity {
    /// Process id.
    pub pid: u32,
    /// Start time in whatever unit the platform reports. `None` when it cannot be read.
    pub start_time: Option<u64>,
}

impl ProcessIdentity {
    /// True when both describe the same process: the same id and the same start time.
    ///
    /// A start time that could not be read on either side settles it as "no". The process
    /// id alone can have changed hands, on Windows within moments, and the cost of saying
    /// no is one more question, while a wrong yes lets a stranger sign.
    #[must_use]
    pub fn is_same_process(&self, other: &Self) -> bool {
        self.pid == other.pid
            && matches!((self.start_time, other.start_time), (Some(mine), Some(theirs)) if mine == theirs)
    }
}

/// A requesting process and where it sits in the process tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lineage {
    /// The process that connected to the agent.
    pub process: ProcessIdentity,
    /// Its process group, on systems that have them.
    pub process_group: Option<u32>,
    /// Parent, grandparent and so on, nearest first.
    pub ancestors: Vec<ProcessIdentity>,
}

impl Lineage {
    /// How far up the tree a later request may sit below the approved parent.
    const FAMILY_DEPTH: usize = 3;

    /// True when `later` belongs to the family this lineage was approved for:
    ///
    /// - it is the same process;
    /// - it is in the same process group, which covers a shell pipeline or job;
    /// - the approved process's parent is among its nearest ancestors, which covers the
    ///   helpers one tool spawns in a row (`git` starting an `ssh-keygen` per commit).
    #[must_use]
    pub fn covers(&self, later: &Self) -> bool {
        if self.process.is_same_process(&later.process) {
            return true;
        }
        if let (Some(mine), Some(theirs)) = (self.process_group, later.process_group)
            && mine == theirs
        {
            return true;
        }
        self.ancestors.first().is_some_and(|approved_parent| {
            later
                .ancestors
                .iter()
                .take(Self::FAMILY_DEPTH)
                .any(|ancestor| ancestor.is_same_process(approved_parent))
        })
    }
}

#[derive(Debug)]
struct Grant<K> {
    key: K,
    origin: Origin,
    lineage: Lineage,
    /// `None` when `now + duration` does not fit in an `Instant`: the grant lasts until it
    /// is revoked.
    expires_at: Option<Instant>,
}

/// The live burst grants, keyed by a caller-chosen key identifier.
#[derive(Debug)]
pub struct BurstGrants<K> {
    grants: Vec<Grant<K>>,
}

impl<K> Default for BurstGrants<K> {
    fn default() -> Self {
        Self { grants: Vec::new() }
    }
}

impl<K: PartialEq> BurstGrants<K> {
    /// Records a grant that lasts `duration` from `now`. A duration too large to add to
    /// `now` lasts until the grant is revoked, instead of panicking.
    pub fn grant(
        &mut self,
        key: K,
        origin: Origin,
        lineage: Lineage,
        now: Instant,
        duration: Duration,
    ) {
        self.prune(now);
        self.grants.push(Grant { key, origin, lineage, expires_at: now.checked_add(duration) });
    }

    /// True when a live grant covers a request for `key` from `origin` by `lineage`.
    pub fn covers(&mut self, key: &K, origin: &Origin, lineage: &Lineage, now: Instant) -> bool {
        self.prune(now);
        self.grants.iter().any(|grant| {
            grant.key == *key && grant.origin == *origin && grant.lineage.covers(lineage)
        })
    }

    /// Drops every grant for `key`, for when the key is locked.
    pub fn revoke(&mut self, key: &K) {
        self.grants.retain(|grant| grant.key != *key);
    }

    /// Drops every grant.
    pub fn clear(&mut self) {
        self.grants.clear();
    }

    fn prune(&mut self, now: Instant) {
        self.grants.retain(|grant| grant.expires_at.is_none_or(|expires_at| expires_at > now));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn process(pid: u32) -> ProcessIdentity {
        ProcessIdentity { pid, start_time: Some(pid as u64 * 10) }
    }

    fn lineage(pid: u32, group: Option<u32>, ancestors: &[u32]) -> Lineage {
        Lineage {
            process: process(pid),
            process_group: group,
            ancestors: ancestors.iter().copied().map(process).collect(),
        }
    }

    #[test]
    fn identity_needs_the_same_id_and_a_start_time_known_on_both_sides() {
        let original = ProcessIdentity { pid: 100, start_time: Some(5) };
        assert!(original.is_same_process(&ProcessIdentity { pid: 100, start_time: Some(5) }));
        // Same pid, later start: the pid was recycled.
        assert!(!original.is_same_process(&ProcessIdentity { pid: 100, start_time: Some(9) }));
        assert!(!original.is_same_process(&ProcessIdentity { pid: 101, start_time: Some(5) }));
        // A start time nobody could read proves nothing: the pid may have changed hands.
        let unread = ProcessIdentity { pid: 100, start_time: None };
        assert!(!original.is_same_process(&unread), "(one start time unread)");
        assert!(!unread.is_same_process(&original), "(one start time unread, other side)");
        assert!(!unread.is_same_process(&unread), "(both start times unread)");
    }

    #[test]
    fn a_grant_does_not_pass_to_a_process_whose_start_time_is_unread() {
        let approved = lineage(10, None, &[2, 1]);
        let mut same_pid = lineage(10, None, &[7, 1]);
        same_pid.process.start_time = None;
        assert!(!approved.covers(&same_pid), "(same pid, start time unread)");
        let mut same_parent_pid = lineage(11, None, &[2, 1]);
        same_parent_pid.ancestors[0].start_time = None;
        assert!(!approved.covers(&same_parent_pid), "(parent's start time unread)");
    }

    #[test]
    fn lineage_covers_the_same_process() {
        let approved = lineage(10, None, &[2, 1]);
        assert!(approved.covers(&lineage(10, None, &[2, 1])));
    }

    #[test]
    fn lineage_covers_siblings_spawned_by_the_same_parent() {
        // git (pid 2) starts ssh-keygen 10, then 11, then 12.
        let approved = lineage(10, None, &[2, 1]);
        assert!(approved.covers(&lineage(11, None, &[2, 1])));
        // A helper one level deeper, such as git -> sh -> ssh-keygen.
        assert!(approved.covers(&lineage(12, None, &[50, 2, 1])));
        // Too deep to count as the same run.
        assert!(!approved.covers(&lineage(13, None, &[52, 51, 50, 2, 1])));
    }

    #[test]
    fn lineage_does_not_cover_an_unrelated_process() {
        let approved = lineage(10, Some(10), &[2, 1]);
        assert!(!approved.covers(&lineage(20, Some(20), &[3, 1])));
        // Sharing only a distant ancestor (the session leader) is not enough.
        assert!(!approved.covers(&lineage(21, None, &[3, 1])));
    }

    #[test]
    fn lineage_covers_the_same_process_group() {
        let approved = lineage(10, Some(77), &[2, 1]);
        assert!(approved.covers(&lineage(30, Some(77), &[9, 8])));
        assert!(!approved.covers(&lineage(30, None, &[9, 8])));
    }

    #[test]
    fn a_recycled_parent_pid_is_not_the_approved_parent() {
        let approved = lineage(10, None, &[2, 1]);
        let mut impostor = lineage(11, None, &[2, 1]);
        impostor.ancestors[0].start_time = Some(999);
        assert!(!approved.covers(&impostor));
    }

    #[test]
    fn a_process_with_no_known_parent_covers_only_itself() {
        let approved = lineage(10, None, &[]);
        assert!(approved.covers(&lineage(10, None, &[])));
        assert!(!approved.covers(&lineage(11, None, &[])));
    }

    #[test]
    fn grant_is_scoped_to_key_origin_and_family_until_it_expires() {
        let now = Instant::now();
        let mut grants = BurstGrants::default();
        let approved = lineage(10, None, &[2, 1]);
        grants.grant("infra", Origin::Local, approved.clone(), now, Duration::from_secs(30));

        let sibling = lineage(11, None, &[2, 1]);
        assert!(grants.covers(&"infra", &Origin::Local, &sibling, now + Duration::from_secs(29)));
        assert!(!grants.covers(&"git", &Origin::Local, &sibling, now));
        assert!(!grants.covers(&"infra", &Origin::Wsl, &sibling, now));
        assert!(!grants.covers(&"infra", &Origin::Local, &lineage(40, None, &[4]), now));
        assert!(!grants.covers(&"infra", &Origin::Local, &sibling, now + Duration::from_secs(30)));
    }

    /// Regression: `now + duration` panicked for a duration too large for an `Instant`.
    #[test]
    fn an_unrepresentable_expiry_lasts_until_revoked() {
        let now = Instant::now();
        let mut grants = BurstGrants::default();
        let approved = lineage(10, None, &[2]);
        grants.grant("a", Origin::Local, approved.clone(), now, Duration::MAX);
        let much_later = now + Duration::from_secs(10 * 365 * 24 * 3600);
        assert!(grants.covers(&"a", &Origin::Local, &approved, much_later));
        grants.revoke(&"a");
        assert!(!grants.covers(&"a", &Origin::Local, &approved, much_later));
    }

    #[test]
    fn revoke_and_clear_drop_grants() {
        let now = Instant::now();
        let mut grants = BurstGrants::default();
        let approved = lineage(10, None, &[2]);
        for key in ["a", "b", "c"] {
            grants.grant(key, Origin::Local, approved.clone(), now, Duration::from_secs(30));
        }
        grants.revoke(&"a");
        assert!(!grants.covers(&"a", &Origin::Local, &approved, now));
        assert!(grants.covers(&"b", &Origin::Local, &approved, now));
        grants.clear();
        assert!(!grants.covers(&"b", &Origin::Local, &approved, now));
        assert!(!grants.covers(&"c", &Origin::Local, &approved, now));
    }
}
