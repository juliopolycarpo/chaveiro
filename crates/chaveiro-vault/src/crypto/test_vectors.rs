// SPDX-License-Identifier: GPL-3.0-or-later

//! Known-answer data for the tests.
//!
//! Unless noted, values come from the test accounts and test vectors of the Bitwarden SDK
//! (`bitwarden/sdk-internal`: `bitwarden-core/src/client/test_accounts.rs`,
//! `bitwarden-crypto/src/enc_string/symmetric.rs`, `bitwarden-crypto/src/keys/master_key.rs`,
//! `bitwarden-vault/src/cipher/blob/sealed.rs`). They are used as data only.

/// Master password of the SDK test accounts.
pub(crate) const PASSWORD: &str = "asdfasdfasdf";

/// `test@bitwarden.com`, a V1 account: PBKDF2 600000, salt = email.
pub(crate) mod v1 {
    pub(crate) const EMAIL: &str = "test@bitwarden.com";
    pub(crate) const WRAPPED_USER_KEY: &str = "2.Q/2PhzcC7GdeiMHhWguYAQ==|GpqzVdr0go0ug5cZh1n+uixeBC3oC90CIe0hd/HWA/pTRDZ8ane4fmsEIcuc8eMKUt55Y2q/fbNzsYu41YTZzzsJUSeqVjT8/iTQtgnNdpo=|dwI+uyvZ1h/iZ03VQ+/wrGEFYVewBUUl/syYgjsNMbE=";
    pub(crate) const WRAPPED_PRIVATE_KEY: &str = "2.yN7l00BOlUE0Sb0M//Q53w==|EwKG/BduQRQ33Izqc/ogoBROIoI5dmgrxSo82sgzgAMIBt3A2FZ9vPRMY+GWT85JiqytDitGR3TqwnFUBhKUpRRAq4x7rA6A1arHrFp5Tp1p21O3SfjtvB3quiOKbqWk6ZaU1Np9HwqwAecddFcB0YyBEiRX3VwF2pgpAdiPbSMuvo2qIgyob0CUoC/h4Bz1be7Qa7B0Xw9/fMKkB1LpOm925lzqosyMQM62YpMGkjMsbZz0uPopu32fxzDWSPr+kekNNyLt9InGhTpxLmq1go/pXR2uw5dfpXc5yuta7DB0EGBwnQ8Vl5HPdDooqOTD9I1jE0mRyuBpWTTI3FRnu3JUh3rIyGBJhUmHqGZvw2CKdqHCIrQeQkkEYqOeJRJVdBjhv5KGJifqT3BFRwX/YFJIChAQpebNQKXe/0kPivWokHWwXlDB7S7mBZzhaAPidZvnuIhalE2qmTypDwHy22FyqV58T8MGGMchcASDi/QXI6kcdpJzPXSeU9o+NC68QDlOIrMVxKFeE7w7PvVmAaxEo0YwmuAzzKy9QpdlK0aab/xEi8V4iXj4hGepqAvHkXIQd+r3FNeiLfllkb61p6WTjr5urcmDQMR94/wYoilpG5OlybHdbhsYHvIzYoLrC7fzl630gcO6t4nM24vdB6Ymg9BVpEgKRAxSbE62Tqacxqnz9AcmgItb48NiR/He3n3ydGjPYuKk/ihZMgEwAEZvSlNxYONSbYrIGDtOY+8Nbt6KiH3l06wjZW8tcmFeVlWv+tWotnTY9IqlAfvNVTjtsobqtQnvsiDjdEVtNy/s2ci5TH+NdZluca2OVEr91Wayxh70kpM6ib4UGbfdmGgCo74gtKvKSJU0rTHakQ5L9JlaSDD5FamBRyI0qfL43Ad9qOUZ8DaffDCyuaVyuqk7cz9HwmEmvWU3VQ+5t06n/5kRDXttcw8w+3qClEEdGo1KeENcnXCB32dQe3tDTFpuAIMLqwXs6FhpawfZ5kPYvLPczGWaqftIs/RXJ/EltGc0ugw2dmTLpoQhCqrcKEBDoYVk0LDZKsnzitOGdi9mOWse7Se8798ib1UsHFUjGzISEt6upestxOeupSTOh0v4+AjXbDzRUyogHww3V+Bqg71bkcMxtB+WM+pn1XNbVTyl9NR040nhP7KEf6e9ruXAtmrBC2ah5cFEpLIot77VFZ9ilLuitSz+7T8n1yAh1IEG6xxXxninAZIzi2qGbH69O5RSpOJuJTv17zTLJQIIc781JwQ2TTwTGnx5wZLbffhCasowJKd2EVcyMJyhz6ru0PvXWJ4hUdkARJs3Xu8dus9a86N8Xk6aAPzBDqzYb1vyFIfBxP0oO8xFHgd30Cgmz8UrSE3qeWRrF8ftrI6xQnFjHBGWD/JWSvd6YMcQED0aVuQkuNW9ST/DzQThPzRfPUoiL10yAmV7Ytu4fR3x2sF0Yfi87YhHFuCMpV/DsqxmUizyiJuD938eRcH8hzR/VO53Qo3UIsqOLcyXtTv6THjSlTopQ+JOLOnHm1w8dzYbLN44OG44rRsbihMUQp+wUZ6bsI8rrOnm9WErzkbQFbrfAINdoCiNa6cimYIjvvnMTaFWNymqY1vZxGztQiMiHiHYwTfwHTXrb9j0uPM=|09J28iXv9oWzYtzK2LBT6Yht4IT4MijEkk0fwFdrVQ4=";
    pub(crate) const ORGANIZATION_KEY: &str = "4.rY01mZFXHOsBAg5Fq4gyXuklWfm6mQASm42DJpx05a+e2mmp+P5W6r54WU2hlREX0uoTxyP91bKKwickSPdCQQ58J45LXHdr9t2uzOYyjVzpzebFcdMw1eElR9W2DW8wEk9+mvtWvKwu7yTebzND+46y1nRMoFydi5zPVLSlJEf81qZZ4Uh1UUMLwXz+NRWfixnGXgq2wRq1bH0n3mqDhayiG4LJKgGdDjWXC8W8MMXDYx24SIJrJu9KiNEMprJE+XVF9nQVNijNAjlWBqkDpsfaWTUfeVLRLctfAqW1blsmIv4RQ91PupYJZDNc8nO9ZTF3TEVM+2KHoxzDJrLs2Q==";

    // Computed independently with Python's `cryptography` from the values above.
    pub(crate) const SERVER_PASSWORD_HASH: &str = "8HT+qrqqhBaGEIHp9mwuv1ivoW9r6yaauAkOCYbe+SM=";
    pub(crate) const USER_KEY_SHA256: &str =
        "ebfce3931bed9a0e727590e9e99afe8d309e6c89c3e0faa251a53e34f4e9fe77";
    pub(crate) const USER_KEY_ID: &str = "1b8c188c823891f64b2cb36afc678d21";
    pub(crate) const PRIVATE_KEY_SHA256: &str =
        "40e0760c94f066359c5d664c162a12765db8a25d57fe928da4a2f290c67ff8d4";
    pub(crate) const ORGANIZATION_KEY_SHA256: &str =
        "5a5eb3a1097cb626241b9dfedddfd19c454157a6254d3ac7439954e56dd3f720";
    /// The same organization key encrypted to the account's public key as type 3
    /// (OAEP-SHA256) and type 6 (OAEP-SHA1 with a zero MAC), with Python's `cryptography`.
    pub(crate) const ORGANIZATION_KEY_TYPE3: &str = "3.powsAHT/bibEEZHz5cf0pFuGDyJ1VneDOTs2LXEKN4IiTY56nY3G4mwgqTNfPIQEyYhTUfc4HYz5XPSk4IMraQyDDkZvhhxfIQQ4xMRJy6uh8hHKUhlnmkrXbO5wJeQPMK3eDltN0DSJln7NdbhQ03mLN24TmpunUUr9iDRYWBeY4A/GWxOWdK05vyqa7djsSGPQG3gb2HV6WMDlQZKo/76QrcNkgIR6B6HQ3Kp1jB0negcGb2zV1tnCfBjChoAbCA+Owi9g9EUiuQ6VmtV1NXyUn6pIp9RJg8PV2ZCZx1ie4ov13+1umgBKrmHNjGBqp2fXymMnlVVnxfzUnTsvEA==";
    pub(crate) const ORGANIZATION_KEY_TYPE6: &str = "6.AWapDTjRUCpRBbV3X4WELXafX6RWfDJK4cyPab57HX1sgENvYxnn2GpC6bzOzZ1+eS2j6rKw3TbrmW2SGMOhJxZi92etavarKbtEnl0YiSm9VUqh63AKODoNWcvOhuoj/OvmeM8mnm8iHwKeSQlhZoDsbAwIf3pZPvVcrEcRrlileKNlZk/FNwauyeRT9PpDm3DZY9fRNNzZJfMmxY/fS2pQEBRzsJZzmkYcKIHGwlWJfp/6OJRn4sp8C/agLtd8OgcS1E4oW9T1HoI3MdL0/APe3GB9grf1dcFgcgQmgKFigIGeZ5MXVJJnObWY9+s6qEYBajWvgvI+kJbaB25C5Q==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
}

/// `legacy@bitwarden.com`: user key wrapped as type 0 under the unstretched master key.
pub(crate) mod legacy {
    pub(crate) const WRAPPED_USER_KEY: &str = "0.8UClLa8IPE1iZT7chy5wzQ==|6PVfHnVk5S3XqEtQemnM5yb4JodxmPkkWzmDRdfyHtjORmvxqlLX40tBJZ+CKxQWmS8tpEB5w39rbgHg/gqs0haGdZG4cPbywsgGzxZ7uNI=";
    pub(crate) const USER_KEY: [u8; 64] = [
        12, 95, 151, 203, 37, 4, 236, 67, 137, 97, 90, 58, 6, 127, 242, 28, 209, 168, 125, 29, 118,
        24, 213, 44, 117, 202, 2, 115, 132, 165, 125, 148, 186, 215, 234, 137, 24, 169, 227, 29,
        218, 57, 180, 237, 73, 91, 189, 51, 253, 26, 17, 52, 226, 4, 134, 75, 194, 208, 178, 133,
        128, 224, 140, 167,
    ];
}

/// The V2 upgrade of `test@bitwarden.com`: XAES-256-GCM user key, type 7 private and signing
/// keys.
pub(crate) mod v2 {
    /// The decrypted user key: base64 of the padded COSE_Key.
    pub(crate) const USER_KEY: &str = "pQEEAlCxZkKFDpp70P5mWPmOjf3xAzoAARF5BIQDBAUGIFggCFcd6XLISUfLaITyU9yimrYHacdS5XhBayO2663jdSUB";
    pub(crate) const WRAPPED_PRIVATE_KEY: &str = "7.g1gdowE6AAEReQMZARwEULFmQoUOmnvQ/mZY+Y6N/fGhBVgYe16rmgYXX3Orgo6y5U5Z8eb+JHTGfcivWQTR+1rVWtHJhEm8G/AtE78Ud3S8qxZmstUKhC5u9xgPvx2e8Fe8QL80Dv0WoEsy0XEb+5EFd8xDlu7OBuCVv2MaoJ/XzAkbpn9IT1vMCPhvRuaktIWMNrQgJ1jnmqjTGObftA02sHnj938tLRNfilw8ln/PBO2GBZQVzTUYfnc+mBeedGyZAxhSxyUwtFB8h3HC/t9BGtLT/bm83Df8rwTc+rGFL5r+T6vczQ+6hvF6kKpUb37XwgLEDsc+J4UTb+4zHaDcTioOYq6Hki8PrsN9PWL57nkhRMi3fKgfz8GDtY+pjp7D9HYV6OMuveSK9l+h16enJwiFDy6XEx+eth4aHPT5hybnOfTWbkEIhUmPD3K2JKvUUxeL9Z6e1EtSylVitO4Lit485KYaY8VASW4MnAzPOUQVwZ4jowHr5X8g0jVtHiLeUuOwDGcqjO/q6//tkiCwjW/W79jk4eqMtqPbOl0XelYVmM4KZCslPZ+2IYS56g/gl8Q2Oj9UGq7QJCsZvV9rBNa4wS3uC9atoWWRqO2PTWkVTurakkK3Fc9VP2bC1lJaWoWVjYpyJJVZh77ktpD3VrFdrT62+de0iaWUAtAr/1ALToNzoTYu3ihyGb6FZMN//XLTKk8GhZGVCluEDClHnziBxCX7Qg/0HRiU7EjsYGhpFnmG2XkvZQb9Pds8gucTbmbUeVfjXZ/IOLm16G/tdit2VIf80zcsvhgxTYys4Cm12N+62fM3aT5L9lqWvBYOMDksy00/3uLPzWbLFWbKItaC1c+bceGS7UDrLim6Pm/Voo2jXCi6EHpXX2/THrJybRDwqmQi7UVWXR3aPx//q9busEXxRyeu0m4lq2AjhQWhOvfPjpJzNX1hRE9Bu7UKYJhUF6DAsXFFKpob0LoARpcjGLFLcO61yV6He2nQFAa+ULXxhrKbISzqO3Q2xMs2p3jQ4Ctm0T+03w9Y5/Yf1qNKaL6AayA2nf0thYgh+OHNEnnkFwvBnTyB5B32E+/cUy7bb3329Pz7h+ruLo5IhGZM5GiEjF4vOSZmZJZ1t2eR4U7oxX0VTpwFPPBUQ3O7A5C2l0g/pGCFda4QlgR5qRA09kaAd9VBSJbQABGH0zWlXNPAjPQ6M9CxxTv9lM/72RSzTvnJqjQNpWGQjYuTi++EN5QZ37Nmlcw9eSa6X1C97ADndWV46dlFowUUDXiczi+Q0bZmFtpvkRg0TWlicS/cURLIfpG7sGwgqIis5R4haQ+RDB1+4oC0xmncWqy7vMESW6trh+icEL2PybwGPnzdngUqEIw5fG9huX3BmxbJjukSjWWk2CH8AaY2lHRXttzpOhpfP9c1cmrwXXUuHwTFMiKdmdwSqGbgebUP25kB9priXO88Jri3Wb739KRV5M2k6/9AspCwpOqlKN6MZm2vElNI+cXSWMHeX3666p4ALr7Vu7+q7iw4s4cO09MMJWsaiTaZBsVRhdoocsej+091JM/yJ29TVDJEMp2vEiia8HQ4k2bH9W9XCB71cpygRMYTFRDJ3Yjly4MYg7whBQnkeu8IYagCY6UZ60V73qhKRZJKuiV6ZTC+objnMPMmi9Kd05WmYFab8ZDP8s4yhU0WJNXdZGwpX7pnoi0T+g/y94sfZNGs5QuKgNEX";
    pub(crate) const WRAPPED_SIGNING_KEY: &str = "7.g1gcowE6AAEReQMYZQRQsWZChQ6ae9D+Zlj5jo398aEFWBhuyrTAdu+3y8YJWlKBfdotEItt7r6hGOJZBXJck5n99qNAKrGsn/anHAgVFNV8qbyMrh3X+hyF7F4yVDo2GLUckq91RK5oUCIjrjkZRPhuE4oKYcR0sAr6SM7JLXj/E+VyTNk5vyN3oluI8gMsuKqErWFqJC9pAhAXM8V8ju/x4f64IkA68NkWe3p0av6reJBaSrKjgMmP/fGtSegx2EMDnAu7BMf3p0VL3NJrFWOqyRhReJoVvxjXHqZryGuf81h3G7aPWoAUJNTLy1kYuqM6uEOgHo2Te8BKviM5I5sK8QDbc+8TgL9JNqckcDDnlYNhZLNpMlCr2OSgAMzKib4QP+Jf92jl4rtkpZ5MbQ7ZV8r5ojCZbbbRIKWGbILpHlgiyR3QlgoBYStlQ6PSDY8muSrYAWhT5ACecs2N7tsMAF+ri2I085YEbzYy7mioR39hKAcTAvQKumlYxBalam8Ic4JA2cma5V6SISknYP9XKjtzqJQrS9umLsK3kjr+aHvhhB3nCQhtKcwq+lQnTGHTYLlZx57ReJil3aGQeEA7SJR3QhGWRhM8TTxI9npIbOZ92/EMlWcVzuxBAK9/g5iYc2Eq/4HeodiQmJDXf6+wmzW8h5XfJsCkGOvHIr8BQpZEaC9NNAeMhDrJGYntV6NtsPLbM2x++dZR3drf8FtKO7jUd83b5O/FB8jwHto9WqEVNiIVZYeGJcRgbrzkngv9PGZWkqaAwrID7ZkA1etsjo3hnMKDAYKawujAOcz6QiPMg0GcSJIKWHtSU9pE0xnbevHxFbCgcuQVZ1EpeMx4p7UwYtstAgJkUs2vcLE1qWi2vaCDltDXmnGRWbDbl4atY1wjk1lrOQ9WNqNw8+dvOpay8V++EO3NovbflWvLb+OCM/iVDzkBYJ9GJ1mJ3QT2gPMrEmUWGCJZdGdemSoqzHDp6WSBelvuqCFxr7XRk+LjqVxNe5aZayucYkm7xYEmI6ygL9rticjYjot0imeMbEVZNz7QYtuOh385Y9ajArkK7KpwPy0Zfmqd8o2xh8Ov9pcw2PlZYwfCw808Namdi33SZRJgVt8lErk87hd0qNxdAY5vk9KPUmdNTLsMJ2+nWuNqgH6hPHijxOwi5TlaRERMZdepoq7LjLvW9QPpHtSDh28YSPSdWo4Dpc0kQlXttUu6KSmzMlelPNRPNafXK3tnAlyxTBGo1PEQymJWJAqLTWgEF4ai13QDjZnkcXR60XXRMu55fK2hoicND+rI9ienV0Q5ICM7RPNuEdiOTtd89cKO1CtD3wDiR+L3fy+PV+rSgz5uMYIXAetEmmHKV4NrIOxNJmzryoFcoCg9jjFYZqjUM3Mo//fC4Kx1r3lFhO6Md0pjcOzW91e3p4Qq7FKgxBisViKBJiqySVaLCCm711mLU0Pjz4RGyErUWamKr1CXaha8d90tbQsQyHkHf6aLtYYCsnUR+W/zjUFwIaPxjL03G8j/Csm+BqtD8YIoxdVSkMj8DMeVKrZ+LwM2FKi3+XMNYos1n8E+VY7HQKhqrWCMDzyVQdwal3iLKw4ropoGofgJ/jL8evbOCRRZ83GJOHqRgAK9jvhq16IeEYdGLx10W7CF2HDz/QmkcoDtpWtkvRCgPMV/Ze2r2+dujl8PHfY8kM6sWKPxPNww2vYBy1VnIn5x6FRBNNfh6e5I/jXkD1gCs906pCdXBP07288FnFq7NOKpasyVxpEACo7NAo/XwQQaME8ipVvnH0T5TDnhhkCLKrx5Z8N2gUKmfAfeTgOPs0EgQ0+mrK7tUJ7KsU1TBPLhS+DzqHA75IV/zOMbzaM1DhO++2E73bOwIZZ7JKWAJUFSJBudfedH1xMBvKFRAm8n1HOAASKipROmfTYglMDRHwgdtdxpqw==";

    /// The user key above wrapped as type 2 under the stretched master key of
    /// [`super::PASSWORD`], salt `test@bitwarden.com`, Argon2id t=2 m=16 p=1, IV `42`*16.
    /// Computed independently with Python's `cryptography`.
    pub(crate) const WRAPPED_USER_KEY_ARGON2: &str = "2.QkJCQkJCQkJCQkJCQkJCQg==|DhKwwRxz8Vp2t+QWm0ic1yOdVOd1GvJJT2vwaZRliwZM6J9nAyf5D/dDEF5u+74sf4RJ990sEKJ3SAtwIzS4VT/d/6cM7ijCwSOTmq/ieIQ=|VlqosIqy1s2K0sPoujejdScV0jVmIXAh8qnaXiH+FU8=";
}

/// Type 7 with alg -70011 under the AES-CBC-HMAC key `0..64`.
pub(crate) const CBC_HMAC_COSE_PLAINTEXT: &str = "Type 7 AES-256-CBC-HMAC test vector";
pub(crate) const CBC_HMAC_COSE_ENC_STRING: &str = "7.g1g/owE6AAERegN4I2FwcGxpY2F0aW9uL3guYml0d2FyZGVuLnV0ZjgtcGFkZGVkBFCsTs/7Lgh6WRgNHdGZULjpoQVQXYJbsJat2eG+9CcclU7mqVhwKiZITE/+y7LqmpX+A+QS7iZ3Ng/0/+zZnW/TFQ//5t5qnJl6p0GV3t804h4rSfwEGtXvI27//Uaup0KEq+XU8kwx5m4VSq8JarD48spPgxlrmpLncTpFgIh+Z6YDPc300PsAbOj+bHT+dSLFH7cRHA==";

/// Type 2 under the key `0..64` with IV `01..10`, computed independently with Python's
/// `cryptography`.
pub(crate) const TYPE2_PLAINTEXT: &str = "chaveiro type 2 vector";
pub(crate) const TYPE2_ENC_STRING: &str = "2.AQIDBAUGBwgJCgsMDQ4PEA==|Sq3DTNjefw+kuN49lDh/Z0ddyH8qarPOKzpQ1lqYYEs=|T2vyRZIyXD3koeVHsLpv/U5R57eZYdOZg+qM+Y/GgVM=";

/// A sealed item blob and the 64-byte key that wraps its CEK.
pub(crate) mod blob {
    pub(crate) const ITEM_KEY: &str =
        "ytx2yTeNHMbFXIV0Et+PdH12TP6Od/SSJPryvQPqh3xacJI6Z1f3fyRjvNa5mhq/jncIN6KRkv+2j3EaS2D9cA==";
    pub(crate) const SEALED: &str = r#"{"format_version":1,"wrapped_cek":"2.lWM2PaWJINJGmKz4FMN8ew==|bZ5qtkbxjniS1098TVzm63IKQOUgffznGkPP9LqvT5i7Y9wLjlhpxAB2h3icZvgGGtlMBWv5I21GnlcNjG830EBFyC+VaaeJtJoslu0+zpo=|jy4zv45oVDgbBV9N+E38I1KKHgMbZ+agJvGgHH+82Ls=","envelope":"g1hHpQEDA3gjYXBwbGljYXRpb24veC5iaXR3YXJkZW4uY2Jvci1wYWRkZWQEUOsIztihvsPzeLfnHjp76pY6AAE4gQI6AAE4gAGhBUzhTmCubZnEmR36ZJtYcUPFbv7gfSbFKNpQVoO/LB0Rc+xusns6bnK5oX972HnKQ6JRX4lYGrHoXxQFU15WJFqEVFR9QJf3wb3UjdVQ9d0aIGZuPr3H+TGr8rNk0UrEDcPsPrLEoEMkPgXqCwpd9aevAJM/6UqnzsqEK4NSBBTT"}"#;
    /// The blob's `content`, as JSON.
    pub(crate) const CONTENT_JSON: &str = r#"{"name":"Test Cipher","notes":"Some notes","typeData":{"type":"secureNote","secureNoteType":0}}"#;
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    super::encoding::hex_encode(&sha2::Sha256::digest(bytes))
}
