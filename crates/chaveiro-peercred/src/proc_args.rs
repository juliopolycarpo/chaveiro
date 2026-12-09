// SPDX-License-Identifier: MIT OR Apache-2.0

//! The buffer macOS returns for `sysctl(CTL_KERN, KERN_PROCARGS2, pid)`.
//!
//! It is parsed here, apart from the system call, so the layout is tested on every host.

/// Layout: a native-endian `int` argument count, the executable path and a NUL, any number
/// of padding NULs, then `argc` NUL-terminated arguments, then the environment.
///
/// Returns the arguments, starting with `argv[0]`; `None` if the buffer does not have that
/// layout or holds no argument. An empty `argv[0]` is dropped with the padding NULs that
/// precede it, which no real program starts with.
///
/// The count comes from the buffer, and a process can rewrite its own argument area: with
/// fewer arguments than the count says, `KEY=VALUE` strings of its environment fill the
/// rest. That is the peer's own data, as `/proc/<pid>/cmdline` is on Linux; no trust
/// decision reads it, only what is shown and logged.
pub(crate) fn parse(buffer: &[u8]) -> Option<Vec<String>> {
    let (count, rest) = buffer.split_at_checked(size_of::<i32>())?;
    let count = usize::try_from(i32::from_ne_bytes(count.try_into().ok()?)).ok()?;
    let path_end = rest.iter().position(|&byte| byte == 0)?;
    let after_path = rest.get(path_end..)?;
    let first_argument = after_path.iter().position(|&byte| byte != 0)?;
    let arguments: Vec<String> = after_path
        .get(first_argument..)?
        .split(|&byte| byte == 0)
        .take(count)
        .map(|argument| String::from_utf8_lossy(argument).into_owned())
        .collect();
    (!arguments.is_empty()).then_some(arguments)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn buffer(count: i32, path: &str, padding: usize, rest: &[&str]) -> Vec<u8> {
        let mut bytes = count.to_ne_bytes().to_vec();
        bytes.extend_from_slice(path.as_bytes());
        bytes.extend(std::iter::repeat_n(0, 1 + padding));
        for part in rest {
            bytes.extend_from_slice(part.as_bytes());
            bytes.push(0);
        }
        bytes
    }

    #[test]
    fn arguments_stop_at_the_count_and_skip_the_padding() {
        // Two arguments, then an environment entry that is not one.
        let bytes = buffer(2, "/usr/bin/ssh", 3, &["ssh", "-T", "HOME=/Users/me"]);
        assert_eq!(parse(&bytes), Some(vec!["ssh".to_owned(), "-T".to_owned()]));
    }

    #[test]
    fn a_buffer_without_the_layout_gives_nothing() {
        assert_eq!(parse(b""), None, "(empty buffer)");
        assert_eq!(parse(&[1, 0]), None, "(buffer shorter than the count)");
        assert_eq!(parse(&buffer(0, "/bin/x", 0, &["x"])), None, "(zero arguments)");
        assert_eq!(parse(&buffer(-1, "/bin/x", 0, &["x"])), None, "(negative count)");
        assert_eq!(parse(&1_i32.to_ne_bytes()), None, "(no path)");
        assert_eq!(parse(&buffer(1, "/bin/x", 4, &[])), None, "(path without arguments)");
    }

    #[test]
    fn a_count_above_the_arguments_present_keeps_what_is_there() {
        let bytes = buffer(9, "/bin/x", 0, &["x", "y"]);
        assert_eq!(parse(&bytes), Some(vec!["x".to_owned(), "y".to_owned(), String::new()]));
    }
}
