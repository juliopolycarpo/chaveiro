// SPDX-License-Identifier: MIT OR Apache-2.0

//! Whether a peer runs in the same namespaces as this process: Linux `/proc/<pid>/ns/*`.
//!
//! A socket bind-mounted into a container reaches the server of the host, and the server
//! sees an ordinary local client: the same user (a rootless container maps its root to the
//! user who started it), a PID it can look up, a name it can read. What sets the container
//! apart is its namespaces, and what names the container is its cgroup.

use std::fmt;

/// A kind of namespace that [`Peer::isolation`](crate::Peer::isolation) compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NamespaceKind {
    /// User and group IDs. A rootless container has its own.
    User,
    /// Process IDs.
    Pid,
    /// The mount table.
    Mount,
}

impl NamespaceKind {
    /// The name `/proc/<pid>/ns` gives the kind.
    pub fn name(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Pid => "pid",
            Self::Mount => "mnt",
        }
    }
}

/// A namespace of the peer that is not this process's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DifferingNamespace {
    /// Which kind of namespace it is.
    pub kind: NamespaceKind,
    /// The peer's namespace, by inode number. `lsns` and `readlink /proc/<pid>/ns/<kind>`
    /// show the same number.
    pub inode: u64,
}

impl fmt::Display for DifferingNamespace {
    /// As the kernel writes the link: `user:[4026532456]`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:[{}]", self.kind.name(), self.inode)
    }
}

/// A container a peer's cgroup names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Container {
    /// The runtime whose naming the cgroup follows: `docker`, `podman`, `containerd` or
    /// `cri-o`.
    pub runtime: &'static str,
    /// The container's ID, 64 hexadecimal digits.
    pub id: String,
}

impl Container {
    /// How many digits of the ID [`Container::short_id`] keeps, as `docker ps` does.
    const SHORT_ID_LENGTH: usize = 12;

    /// The first digits of the ID, enough to find the container with the runtime's tools.
    pub fn short_id(&self) -> &str {
        self.id.get(..Self::SHORT_ID_LENGTH).unwrap_or(&self.id)
    }
}

impl fmt::Display for Container {
    /// `docker 3f2a9c1d4e5b`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.runtime, self.short_id())
    }
}

/// How a peer's namespaces compare with this process's; see
/// [`Peer::isolation`](crate::Peer::isolation).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Isolation {
    /// The peer is in the user, PID and mount namespaces of this process. On a platform
    /// without namespaces every peer is.
    Shared,
    /// The peer is in at least one other namespace of those compared.
    Separate {
        /// The peer's namespaces that differ, never empty.
        namespaces: Vec<DifferingNamespace>,
        /// The container its cgroup names, when it names one this crate knows.
        container: Option<Container>,
    },
    /// The namespaces of the peer could not be read, so nothing says it shares them: it
    /// exited, `hidepid` hides it, or it forbids being inspected (a process that is not
    /// dumpable cannot have its namespace links followed).
    Unreadable {
        /// What failed, for a log line.
        reason: String,
    },
}
