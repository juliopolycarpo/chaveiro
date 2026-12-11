// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reads the namespaces and the cgroup of a process from `/proc` and compares them with ours.

use std::io;

use crate::isolation::{Container, DifferingNamespace, Isolation, NamespaceKind};

/// Every kind compared, in the order a difference is reported.
const COMPARED: [NamespaceKind; 3] =
    [NamespaceKind::User, NamespaceKind::Pid, NamespaceKind::Mount];

/// The files of `/proc` this module reads, so a test can describe a process without having
/// one.
pub(crate) trait ProcessFiles {
    /// The target of `/proc/<pid>/ns/<kind>`: `user:[4026531837]`.
    fn namespace_link(&self, process_id: u32, kind: NamespaceKind) -> io::Result<String>;

    /// The text of `/proc/<pid>/cgroup`.
    fn cgroup(&self, process_id: u32) -> io::Result<String>;
}

/// Compares the namespaces of `peer_id` with those of `own_id`.
///
/// Anything that cannot be read or understood is [`Isolation::Unreadable`], never
/// [`Isolation::Shared`]: a caller that treats shared as "on this computer" must not be told
/// so by a failure.
pub(crate) fn compare(files: &dyn ProcessFiles, own_id: u32, peer_id: u32) -> Isolation {
    let mut differing = Vec::new();
    for kind in COMPARED {
        let own = match inode_of(files, own_id, kind) {
            Ok(inode) => inode,
            Err(error) => return unreadable("this process", own_id, kind, &error),
        };
        let peer = match inode_of(files, peer_id, kind) {
            Ok(inode) => inode,
            Err(error) => return unreadable("the peer", peer_id, kind, &error),
        };
        if peer != own {
            differing.push(DifferingNamespace { kind, inode: peer });
        }
    }
    if differing.is_empty() {
        return Isolation::Shared;
    }
    // A cgroup that cannot be read only leaves the container unnamed: the namespaces already
    // set the peer apart.
    let container = files.cgroup(peer_id).ok().and_then(|text| container_in_cgroup(&text));
    Isolation::Separate { namespaces: differing, container }
}

fn unreadable(whose: &str, process_id: u32, kind: NamespaceKind, error: &io::Error) -> Isolation {
    Isolation::Unreadable {
        reason: format!(
            "(/proc/{process_id}/ns/{}): expected the namespace of {whose} | received: {error}",
            kind.name()
        ),
    }
}

fn inode_of(files: &dyn ProcessFiles, process_id: u32, kind: NamespaceKind) -> io::Result<u64> {
    let link = files.namespace_link(process_id, kind)?;
    parse_namespace_link(&link, kind)
}

/// The inode of a namespace link such as `user:[4026531837]`, which has to name `kind`.
fn parse_namespace_link(link: &str, kind: NamespaceKind) -> io::Result<u64> {
    let inode = link
        .strip_prefix(kind.name())
        .and_then(|rest| rest.strip_prefix(":["))
        .and_then(|rest| rest.strip_suffix(']'))
        .and_then(|digits| digits.parse().ok());
    inode.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected {}:[<inode>] | received: {link:?}", kind.name()),
        )
    })
}

/// The runtimes that name a cgroup after their container: `<prefix><id>`, with `.scope` when
/// the systemd driver made it (`docker-<id>.scope`). Docker's cgroupfs driver uses
/// `docker/<id>` instead, which [`container_in_path`] handles apart.
const SCOPE_PREFIXES: [(&str, &str); 4] = [
    ("docker-", "docker"),
    ("libpod-", "podman"),
    ("cri-containerd-", "containerd"),
    ("crio-", "cri-o"),
];

/// The container a `/proc/<pid>/cgroup` names: `0::/system.slice/docker-<id>.scope` on a
/// unified hierarchy, one line per controller on the old one.
fn container_in_cgroup(text: &str) -> Option<Container> {
    text.lines().filter_map(|line| line.splitn(3, ':').nth(2)).find_map(container_in_path)
}

fn container_in_path(path: &str) -> Option<Container> {
    let mut segments = path.split('/').filter(|segment| !segment.is_empty()).peekable();
    while let Some(segment) = segments.next() {
        let name = segment.strip_suffix(".scope").unwrap_or(segment);
        for (prefix, runtime) in SCOPE_PREFIXES {
            if let Some(id) = name.strip_prefix(prefix).filter(|id| is_container_id(id)) {
                return Some(Container { runtime, id: id.to_owned() });
            }
        }
        // `/docker/<id>`: Docker with the cgroupfs driver.
        if segment == "docker"
            && let Some(id) = segments.peek().filter(|id| is_container_id(id))
        {
            return Some(Container { runtime: "docker", id: (*id).to_owned() });
        }
    }
    None
}

/// A container ID: 64 hexadecimal digits, as every runtime above writes it.
fn is_container_id(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    pub(crate) const OWN_ID: u32 = 100;
    pub(crate) const PEER_ID: u32 = 200;
    const DOCKER_ID: &str = "3f2a9c1d4e5b6a7988c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2";

    /// What `/proc` says about processes that a test describes by hand.
    #[derive(Default)]
    pub(crate) struct FakeProcessFiles {
        links: HashMap<(u32, &'static str), String>,
        cgroups: HashMap<u32, String>,
    }

    impl FakeProcessFiles {
        /// A process in the host's namespaces, numbered as a login session's are.
        pub(crate) fn host_process(mut self, process_id: u32) -> Self {
            self.links.insert((process_id, "user"), "user:[4026531837]".to_owned());
            self.links.insert((process_id, "pid"), "pid:[4026531836]".to_owned());
            self.links.insert((process_id, "mnt"), "mnt:[4026531841]".to_owned());
            self
        }

        pub(crate) fn link(mut self, process_id: u32, kind: &'static str, text: &str) -> Self {
            self.links.insert((process_id, kind), text.to_owned());
            self
        }

        pub(crate) fn without_link(mut self, process_id: u32, kind: &'static str) -> Self {
            self.links.remove(&(process_id, kind));
            self
        }

        pub(crate) fn cgroup_text(mut self, process_id: u32, text: &str) -> Self {
            self.cgroups.insert(process_id, text.to_owned());
            self
        }
    }

    impl ProcessFiles for FakeProcessFiles {
        fn namespace_link(&self, process_id: u32, kind: NamespaceKind) -> io::Result<String> {
            self.links.get(&(process_id, kind.name())).cloned().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, format!("no such process: {process_id}"))
            })
        }

        fn cgroup(&self, process_id: u32) -> io::Result<String> {
            self.cgroups.get(&process_id).cloned().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, format!("no such process: {process_id}"))
            })
        }
    }

    fn two_host_processes() -> FakeProcessFiles {
        FakeProcessFiles::default().host_process(OWN_ID).host_process(PEER_ID)
    }

    fn differing(kind: NamespaceKind, inode: u64) -> DifferingNamespace {
        DifferingNamespace { kind, inode }
    }

    #[test]
    fn a_peer_in_every_namespace_of_this_process_shares_them() {
        assert_eq!(compare(&two_host_processes(), OWN_ID, PEER_ID), Isolation::Shared);
    }

    #[test]
    fn a_peer_in_another_user_namespace_is_separate_and_names_it() {
        let files = two_host_processes().link(PEER_ID, "user", "user:[4026532456]");
        assert_eq!(
            compare(&files, OWN_ID, PEER_ID),
            Isolation::Separate {
                namespaces: vec![differing(NamespaceKind::User, 4_026_532_456)],
                container: None,
            }
        );
    }

    #[test]
    fn each_kind_alone_makes_a_peer_separate_and_all_that_differ_are_listed_in_order() {
        for (kind, name, text) in [
            (NamespaceKind::User, "user", "user:[7]"),
            (NamespaceKind::Pid, "pid", "pid:[7]"),
            (NamespaceKind::Mount, "mnt", "mnt:[7]"),
        ] {
            let files = two_host_processes().link(PEER_ID, name, text);
            assert_eq!(
                compare(&files, OWN_ID, PEER_ID),
                Isolation::Separate { namespaces: vec![differing(kind, 7)], container: None },
                "(namespace {name})"
            );
        }
        let files = two_host_processes()
            .link(PEER_ID, "mnt", "mnt:[9]")
            .link(PEER_ID, "pid", "pid:[8]")
            .link(PEER_ID, "user", "user:[7]");
        let Isolation::Separate { namespaces, .. } = compare(&files, OWN_ID, PEER_ID) else {
            panic!("expected Isolation::Separate | received: other");
        };
        let kinds: Vec<NamespaceKind> = namespaces.iter().map(|found| found.kind).collect();
        assert_eq!(kinds, [NamespaceKind::User, NamespaceKind::Pid, NamespaceKind::Mount]);
    }

    #[test]
    fn a_container_the_cgroup_names_is_reported_with_the_separate_peer() {
        let files = two_host_processes()
            .link(PEER_ID, "user", "user:[4026532456]")
            .cgroup_text(PEER_ID, &format!("0::/system.slice/docker-{DOCKER_ID}.scope\n"));
        let Isolation::Separate { container: Some(container), .. } =
            compare(&files, OWN_ID, PEER_ID)
        else {
            panic!("expected a separate peer in a named container | received: other");
        };
        assert_eq!(container, Container { runtime: "docker", id: DOCKER_ID.to_owned() });
        assert_eq!(container.to_string(), "docker 3f2a9c1d4e5b");
    }

    #[test]
    fn a_cgroup_that_cannot_be_read_leaves_the_separate_peer_unnamed() {
        // No cgroup text was given for the peer: the read fails.
        let files = two_host_processes().link(PEER_ID, "pid", "pid:[5]");
        assert!(matches!(
            compare(&files, OWN_ID, PEER_ID),
            Isolation::Separate { container: None, .. }
        ));
    }

    #[test]
    fn a_cgroup_is_not_read_for_a_peer_that_shares_the_namespaces() {
        let files = two_host_processes()
            .cgroup_text(PEER_ID, &format!("0::/system.slice/docker-{DOCKER_ID}.scope\n"));
        assert_eq!(compare(&files, OWN_ID, PEER_ID), Isolation::Shared);
    }

    #[test]
    fn a_namespace_that_cannot_be_read_is_unreadable_and_never_shared() {
        // A process that is not dumpable, one `hidepid` hides, one that exited.
        for kind in ["user", "pid", "mnt"] {
            let files = two_host_processes().without_link(PEER_ID, kind);
            let Isolation::Unreadable { reason } = compare(&files, OWN_ID, PEER_ID) else {
                panic!("(namespace {kind}): expected Isolation::Unreadable | received: other");
            };
            assert!(
                reason.contains(&format!("/proc/{PEER_ID}/ns/{kind}")) && reason.contains("peer"),
                "(namespace {kind}): expected the path and whose it is | received: {reason}"
            );
        }
    }

    #[test]
    fn a_namespace_of_this_process_that_cannot_be_read_is_unreadable_too() {
        let files = two_host_processes().without_link(OWN_ID, "mnt");
        let Isolation::Unreadable { reason } = compare(&files, OWN_ID, PEER_ID) else {
            panic!("expected Isolation::Unreadable | received: other");
        };
        assert!(reason.contains("this process"), "received: {reason}");
    }

    #[test]
    fn a_link_that_is_not_a_namespace_of_the_asked_kind_is_unreadable() {
        for text in ["", "user:[]", "user:[abc]", "pid:[4026531836]", "user:4026531837", "user:[1"]
        {
            let files = two_host_processes().link(PEER_ID, "user", text);
            let result = compare(&files, OWN_ID, PEER_ID);
            let Isolation::Unreadable { reason } = result else {
                panic!("(link {text:?}): expected Isolation::Unreadable | received: {result:?}");
            };
            assert!(reason.contains(&format!("{text:?}")), "(link {text:?}): received: {reason}");
        }
    }

    #[test]
    fn namespaces_print_as_the_kernel_writes_them() {
        assert_eq!(differing(NamespaceKind::Mount, 4_026_532_001).to_string(), "mnt:[4026532001]");
    }

    #[test]
    fn runtimes_are_told_by_the_name_of_their_cgroup() {
        let id = DOCKER_ID;
        for (path, runtime) in [
            (format!("/system.slice/docker-{id}.scope"), "docker"),
            (format!("/docker/{id}"), "docker"),
            (format!("/docker/{id}/init"), "docker"),
            (
                format!(
                    "/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-{id}.scope/container"
                ),
                "podman",
            ),
            (format!("/machine.slice/libpod-{id}.scope"), "podman"),
            (format!("/system.slice/cri-containerd-{id}.scope"), "containerd"),
            (format!("/kubepods.slice/kubepods-pod1.slice/crio-{id}.scope"), "cri-o"),
        ] {
            let found = container_in_cgroup(&format!("0::{path}\n"));
            assert_eq!(
                found,
                Some(Container { runtime, id: id.to_owned() }),
                "(cgroup path {path})"
            );
        }
    }

    #[test]
    fn the_old_hierarchy_names_the_container_on_any_of_its_lines() {
        let text = format!(
            "12:pids:/\n11:memory:/docker/{DOCKER_ID}\n1:name=systemd:/docker/{DOCKER_ID}\n"
        );
        assert_eq!(
            container_in_cgroup(&text),
            Some(Container { runtime: "docker", id: DOCKER_ID.to_owned() })
        );
    }

    #[test]
    fn a_cgroup_that_names_no_container_names_none() {
        let short = "a".repeat(63);
        let not_hex = "g".repeat(64);
        for text in [
            "".to_owned(),
            "0::/\n".to_owned(),
            "0::/user.slice/user-1000.slice/session-3.scope\n".to_owned(),
            "0::/non-systemd\n".to_owned(),
            format!("0::/system.slice/docker-{short}.scope\n"),
            format!("0::/system.slice/docker-{not_hex}.scope\n"),
            format!("0::/system.slice/docker-{DOCKER_ID}extra.scope\n"),
            format!("0::/mydocker/{DOCKER_ID}\n"),
            "not a cgroup line\n".to_owned(),
        ] {
            assert_eq!(container_in_cgroup(&text), None, "(cgroup text {text:?})");
        }
    }

    #[test]
    fn the_short_id_is_the_first_twelve_digits_and_a_short_one_is_whole() {
        let container = Container { runtime: "podman", id: DOCKER_ID.to_owned() };
        assert_eq!(container.short_id(), "3f2a9c1d4e5b");
        let odd = Container { runtime: "podman", id: "abc".to_owned() };
        assert_eq!(odd.short_id(), "abc");
    }
}
