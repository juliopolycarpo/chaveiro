# chaveiro-ssh-parse

Sans-I/O codec for the ssh-agent protocol, plus analysis of what a sign request is for.
No dependencies, no `unsafe`.

- `read_frame`, `Request`, `Response`: framing, request decoding and reply encoding.
- `SignData::classify`: tells an SSH login (user, algorithm, and the server host key when
  the client is OpenSSH 8.9 or later) from an `SSHSIG` signature (namespace, hash) from
  bytes it cannot describe.
- `SessionBind`: the `session-bind@openssh.com` extension, which tells a local login from a
  forwarded agent connection.

Requests that add keys or lock the agent are recognized but never decoded, so their secrets
are not copied out of the frame.

```rust
use chaveiro_ssh_parse::{Request, Response, read_frame};

let mut connection: &[u8] = &[0, 0, 0, 1, 11]; // One frame: REQUEST_IDENTITIES.
let mut body = Vec::new();
let mut reply = Vec::new();
while read_frame(&mut connection, &mut body)? {
    match Request::parse(&body)? {
        Request::RequestIdentities => Response::Identities(&[]).encode(&mut reply),
        _ => Response::Failure.encode(&mut reply),
    }
}
```

The crate does no cryptography. Verifying a session-bind signature or producing a signature
is the caller's job.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
