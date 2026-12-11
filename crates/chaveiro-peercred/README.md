# chaveiro-peercred

Identifies the process on the other end of a local connection: a Unix stream socket on
Linux and macOS, a named pipe on Windows. A local server can show that process to the user, log it,
and match it against process-tree grants without describing an unrelated process that
inherited a recycled PID.

- `Peer::of_unix_stream` (Linux): PID, UID and GID from `SO_PEERCRED`, pinned with a pidfd
  from `SO_PEERPIDFD` on Linux 6.5 and later, or with the start time from
  `/proc/<pid>/stat` on older kernels.
- `Peer::of_unix_stream` (macOS): UID and GID from `getpeereid`, PID from `LOCAL_PEERPID`,
  and the audit token from `LOCAL_PEERTOKEN`, which must agree with both or the peer is
  refused. The pin is the token's PID version, compared at accept time and on every later
  read with the live token of the PID (`task_name_for_pid`, `task_info`), plus the start time
  from `proc_pidinfo`; where the kernel refuses the task name port, the process's unique ID
  (`PROC_PIDUNIQIDENTIFIERINFO`, never reused) at the token's PID version pins instead.
  macOS has no pidfd, and the kernel reads the token when the option is called, not at
  `connect`: a PID reused by another process of the same user before that read is not
  caught (another user's process fails the UID check), and a peer that executes another
  program before it is identified is accepted as the new image; one that executes after is
  refused. `Peer::pin_strength` says whether the token pin or only the start time was taken,
  with the reason.
- `Peer::of_named_pipe` (Windows): PID from `GetNamedPipeClientProcessId`, pinned with a
  process handle opened right away.
- `Peer::process` returns a `ProcessInfo` (name, executable, arguments, parent, start time,
  session) checked against the pin, and fails once the peer has exited.
- `Peer::isolation` (Linux) compares `/proc/<pid>/ns/{user,pid,mnt}` of the peer with this
  process's, so a client in a container that was handed the socket is told from one on the
  host, and reads the peer's cgroup to name the container (Docker, Podman, containerd,
  CRI-O) when it can. A peer whose links cannot be read (it exited, `hidepid`, not
  dumpable) is `Unreadable`, never `Shared`. It is `Shared` for every peer elsewhere.
- `ProcessInfo::ancestors` walks the parent chain, stopping at a "parent" that started after
  its child, which is how a reused parent PID shows up on Windows.
- `ProcessInfo::working_directory` reads the process's current directory when you ask for
  it (`/proc/<pid>/cwd`, `proc_pidinfo`, the process parameters on Windows) and fails with
  `NotFound` when the start time no longer matches. The process sets its own directory, so
  the answer is a hint for display, not something to base a decision on. On Windows it
  opens the process with `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`, which
  `ProcessInfo` itself does not need. It returns `Unsupported` for a 32-bit target process
  on 64-bit Windows, and for every call made from a program built for a 32-bit target.

```rust
use chaveiro_peercred::Peer;
use std::os::unix::net::UnixListener;

let listener = UnixListener::bind("/run/user/1000/agent.sock")?;
let (stream, _) = listener.accept()?;
let peer = Peer::of_unix_stream(&stream)?;
let process = peer.process()?;
println!("{} (PID {}) asks to sign", process.name, process.process_id);
for parent in process.ancestors(8) {
    println!("  started by {} (PID {})", parent.name, parent.process_id);
}
```

Other platforms compile, and every call there returns `io::ErrorKind::Unsupported`. The only
dependencies are `libc` on Linux and macOS and `windows-sys` on Windows.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
