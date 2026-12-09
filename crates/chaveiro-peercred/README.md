# chaveiro-peercred

Identifies the process on the other end of a local connection: a Unix stream socket on
Linux and macOS, a named pipe on Windows. A local server can show that process to the user, log it,
and match it against process-tree grants without describing an unrelated process that
inherited a recycled PID.

- `Peer::of_unix_stream` (Linux): PID, UID and GID from `SO_PEERCRED`, pinned with a pidfd
  from `SO_PEERPIDFD` on Linux 6.5 and later, or with the start time from
  `/proc/<pid>/stat` on older kernels.
- `Peer::of_unix_stream` (macOS): UID and GID from `getpeereid`, PID from `LOCAL_PEERPID`,
  pinned with the start time from `proc_pidinfo`. macOS has no pidfd; a PID reused between
  the peer's `connect` and the accept-time read is not caught.
- `Peer::of_named_pipe` (Windows): PID from `GetNamedPipeClientProcessId`, pinned with a
  process handle opened right away.
- `Peer::process` returns a `ProcessInfo` (name, executable, arguments, parent, start time,
  session) checked against the pin, and fails once the peer has exited.
- `ProcessInfo::ancestors` walks the parent chain, stopping at a "parent" that started after
  its child, which is how a reused parent PID shows up on Windows.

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
