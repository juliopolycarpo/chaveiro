// SPDX-License-Identifier: GPL-3.0-or-later

//! Shape checks of an SSH key item's public text. The key itself is parsed by the SSH
//! crate; here only the stored public key line and fingerprint are checked, so a locked
//! vault can list them with confidence.

use crate::crypto::encoding::b64_decode;

const ALGORITHMS: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-dss",
];

/// Checks an OpenSSH public key line: `<algorithm> <base64 blob> [comment]`, with a known
/// algorithm, and a blob that starts with the same algorithm name, as the wire format
/// requires. Returns the trimmed line.
pub(crate) fn check_public_key_line(line: &str) -> Result<&str, String> {
    let line = line.trim();
    let mut parts = line.split_whitespace();
    let (Some(algorithm), Some(blob)) = (parts.next(), parts.next()) else {
        return Err(format!(
            "(SSH public key): expected <algorithm> <base64> [comment] | received: {} words",
            line.split_whitespace().count()
        ));
    };
    if !ALGORITHMS.contains(&algorithm) {
        return Err(format!(
            "(SSH public key): expected a known key algorithm | received: {:?}",
            algorithm.chars().take(40).collect::<String>()
        ));
    }
    let bytes = b64_decode("SSH public key blob", blob).map_err(|error| error.to_string())?;
    let name_length = bytes
        .get(..4)
        .and_then(|prefix| <[u8; 4]>::try_from(prefix).ok())
        .map(u32::from_be_bytes)
        .and_then(|length| usize::try_from(length).ok());
    let name =
        name_length.and_then(|length| length.checked_add(4)).and_then(|end| bytes.get(4..end));
    if name != Some(algorithm.as_bytes()) {
        return Err(format!(
            "(SSH public key blob): expected to start with the name {algorithm} | received: {} bytes that do not",
            bytes.len()
        ));
    }
    Ok(line)
}

/// Checks a fingerprint of the form `SHA256:` and 43 unpadded base64 characters.
pub(crate) fn check_fingerprint(text: &str) -> Result<&str, String> {
    let text = text.trim();
    let digest = text.strip_prefix("SHA256:").unwrap_or_default();
    let decoded = b64_decode("SSH fingerprint", digest).ok();
    if digest.len() == 43 && decoded.is_some_and(|bytes| bytes.len() == 32) {
        Ok(text)
    } else {
        Err(format!(
            "(SSH fingerprint): expected SHA256:<43 base64 characters> | received: {} characters",
            text.chars().count()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A made-up Ed25519 public key: the blob has the real layout (name, then 32 bytes).
    const ED25519: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMlVkXwN8YFfq+GJ5d3iGjc5dFTKDtTKSI3ef9wEj9rS test@chaveiro";

    #[test]
    fn accepts_a_well_formed_line_and_fingerprint() {
        assert_eq!(check_public_key_line(&format!("  {ED25519}\n")).unwrap(), ED25519);
        let without_comment = ED25519.rsplit_once(' ').unwrap().0;
        assert_eq!(check_public_key_line(without_comment).unwrap(), without_comment);
        let fingerprint = "SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8";
        assert_eq!(check_fingerprint(fingerprint).unwrap(), fingerprint);
    }

    #[test]
    fn refuses_malformed_text() {
        assert_eq!(
            check_public_key_line("ssh-ed25519").unwrap_err(),
            "(SSH public key): expected <algorithm> <base64> [comment] | received: 1 words"
        );
        assert_eq!(
            check_public_key_line("ssh-foo AAAA").unwrap_err(),
            "(SSH public key): expected a known key algorithm | received: \"ssh-foo\""
        );
        let mismatched = ED25519.replace("ssh-ed25519 ", "ssh-rsa ");
        assert!(
            check_public_key_line(&mismatched)
                .unwrap_err()
                .starts_with("(SSH public key blob): expected to start with the name ssh-rsa"),
        );
        assert!(check_public_key_line("ssh-rsa !!!").unwrap_err().contains("standard base64"));
        for bad in
            ["MD5:aa:bb", "SHA256:short", "", "SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8="]
        {
            assert!(
                check_fingerprint(bad).is_err(),
                "expected an error | received: Ok for {bad:?}"
            );
        }
    }
}
