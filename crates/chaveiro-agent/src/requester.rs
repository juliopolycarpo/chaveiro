// SPDX-License-Identifier: GPL-3.0-or-later

//! Who is on the other end of a connection, for the dialog, the audit log and burst grants.

use chaveiro_core::burst::{Lineage, ProcessIdentity};
use chaveiro_core::wsl_hello::{Hello, HelloProcess};
use chaveiro_peercred::{Peer, ProcessInfo};
use chaveiro_prompt_proto::Process;
use chaveiro_ssh::agent::Requester;

/// How many ancestors are read. Enough to reach the terminal or the editor behind a
/// `git` that started `ssh`, and short enough to show.
const ANCESTOR_LIMIT: usize = 8;

/// Describes the peer of an accepted connection. A peer that already exited, or that
/// cannot be read, is an anonymous requester: it still gets its dialog, without a process
/// line and without the burst option.
#[must_use]
pub fn requester_of(peer: &Peer) -> Requester {
    match peer.process() {
        Ok(process) => {
            let ancestors = process.ancestors(ANCESTOR_LIMIT);
            describe(&process, &ancestors)
        }
        Err(_) => Requester::default(),
    }
}

/// Builds the requester from a process and its ancestors, nearest first.
#[must_use]
pub fn describe(process: &ProcessInfo, ancestors: &[ProcessInfo]) -> Requester {
    let identity =
        |info: &ProcessInfo| ProcessIdentity { pid: info.process_id, start_time: info.start_time };
    Requester {
        process: Some(Process {
            pid: process.process_id,
            name: process.name.clone(),
            executable: process.executable.as_ref().map(|path| path.display().to_string()),
            ancestors: ancestors.iter().map(|ancestor| ancestor.name.clone()).collect(),
        }),
        lineage: Some(Lineage {
            process: identity(process),
            process_group: process.process_group_id,
            ancestors: ancestors.iter().map(identity).collect(),
        }),
        is_ssh_client: is_ssh_client_name(&process.name),
        distribution: None,
    }
}

/// Describes the client a WSL connection speaks for, from the hello the relay sent.
///
/// Everything here is what the listener inside WSL claims, already bounded and cleaned by
/// [`Hello::decode`]. It is shown and recorded, and it scopes burst grants to the claimed
/// process tree, under the `wsl` origin that the key had to allow anyway.
#[must_use]
pub fn requester_from_hello(hello: &Hello) -> Requester {
    let Some(process) = &hello.process else {
        return Requester { distribution: hello.distribution.clone(), ..Requester::default() };
    };
    let identity = |claimed: &HelloProcess| ProcessIdentity {
        pid: claimed.pid,
        start_time: claimed.start_time,
    };
    Requester {
        process: Some(Process {
            pid: process.pid,
            name: process.name.clone(),
            executable: process.executable.clone(),
            ancestors: hello.ancestors.iter().map(|ancestor| ancestor.name.clone()).collect(),
        }),
        lineage: Some(Lineage {
            process: identity(process),
            process_group: process.process_group,
            ancestors: hello.ancestors.iter().map(identity).collect(),
        }),
        is_ssh_client: is_ssh_client_name(&process.name),
        distribution: hello.distribution.clone(),
    }
}

/// Whether an executable name is the OpenSSH client, which may be relaying a request for
/// a remote host rather than asking for itself.
fn is_ssh_client_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.strip_suffix(".exe").unwrap_or(&name) == "ssh"
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn process(process_id: u32, name: &str) -> ProcessInfo {
        ProcessInfo {
            process_id,
            parent_process_id: Some(process_id - 1),
            name: name.to_owned(),
            executable: Some(PathBuf::from("/usr/bin").join(name)),
            command_line: None,
            start_time: Some(u64::from(process_id) * 10),
            process_group_id: Some(7),
            session_id: Some(1),
        }
    }

    #[test]
    fn requester_carries_the_process_its_ancestors_and_its_lineage() {
        let requester = describe(&process(30, "ssh"), &[process(29, "git"), process(28, "bash")]);
        let shown = requester.process.unwrap();
        assert_eq!((shown.pid, shown.name.as_str()), (30, "ssh"));
        assert_eq!(PathBuf::from(shown.executable.unwrap()), PathBuf::from("/usr/bin").join("ssh"));
        assert_eq!(shown.ancestors, ["git", "bash"]);

        let lineage = requester.lineage.unwrap();
        assert_eq!(lineage.process, ProcessIdentity { pid: 30, start_time: Some(300) });
        assert_eq!(lineage.process_group, Some(7));
        assert_eq!(
            lineage.ancestors,
            [
                ProcessIdentity { pid: 29, start_time: Some(290) },
                ProcessIdentity { pid: 28, start_time: Some(280) }
            ]
        );
        assert!(requester.is_ssh_client);
    }

    fn claimed(pid: u32, name: &str) -> HelloProcess {
        HelloProcess {
            pid,
            name: name.to_owned(),
            executable: Some(format!("/usr/bin/{name}")),
            start_time: Some(u64::from(pid) * 10),
            process_group: Some(7),
        }
    }

    #[test]
    fn a_hello_describes_the_claimed_process_its_tree_and_distribution() {
        let hello = Hello {
            version: chaveiro_core::wsl_hello::HELLO_VERSION,
            distribution: Some("Ubuntu".to_owned()),
            process: Some(claimed(30, "ssh")),
            ancestors: vec![claimed(29, "git"), claimed(28, "bash")],
        };
        let requester = requester_from_hello(&hello);
        assert_eq!(requester.distribution.as_deref(), Some("Ubuntu"));
        assert!(requester.is_ssh_client);
        let shown = requester.process.unwrap();
        assert_eq!((shown.pid, shown.name.as_str()), (30, "ssh"));
        assert_eq!(shown.executable.as_deref(), Some("/usr/bin/ssh"));
        assert_eq!(shown.ancestors, ["git", "bash"]);
        let lineage = requester.lineage.unwrap();
        assert_eq!(lineage.process, ProcessIdentity { pid: 30, start_time: Some(300) });
        assert_eq!(lineage.process_group, Some(7));
        assert_eq!(lineage.ancestors.len(), 2);
    }

    #[test]
    fn a_hello_without_a_process_names_only_the_distribution() {
        let hello = Hello {
            version: chaveiro_core::wsl_hello::HELLO_VERSION,
            distribution: Some("Debian".to_owned()),
            ..Hello::default()
        };
        assert_eq!(
            requester_from_hello(&hello),
            Requester { distribution: Some("Debian".to_owned()), ..Requester::default() }
        );
    }

    #[test]
    fn only_the_openssh_client_counts_as_an_ssh_client() {
        for name in ["ssh", "SSH.EXE", "ssh.exe"] {
            assert!(is_ssh_client_name(name), "name {name}");
        }
        for name in ["ssh-keygen", "ssh-add", "sshd", "git", "ssh.exe.bak", ""] {
            assert!(!is_ssh_client_name(name), "name {name}");
        }
        assert!(!describe(&process(30, "ssh-keygen"), &[]).is_ssh_client);
    }

    #[test]
    fn this_process_is_described_through_a_real_connection() {
        use chaveiro_platform::ipc::{Listener, Stream};
        use chaveiro_platform::paths::Endpoint;

        let name = format!("chaveiro-agent-test-requester-{}", std::process::id());
        let endpoint = if cfg!(windows) {
            Endpoint::NamedPipe(name)
        } else {
            Endpoint::UnixSocket(std::env::temp_dir().join(name).join("test.sock"))
        };
        let listener = Listener::bind(&endpoint).unwrap();
        let _client = Stream::connect(&endpoint).unwrap();
        let server = listener.accept().unwrap();

        let requester = requester_of(&server.peer().unwrap());
        let shown =
            requester.process.expect("expected this process to be readable | received: none");
        assert_eq!(shown.pid, std::process::id());
        assert!(!shown.name.is_empty());
        assert_eq!(requester.lineage.unwrap().process.pid, std::process::id());
        if let Endpoint::UnixSocket(path) = &endpoint {
            drop(listener);
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
        }
    }
}
