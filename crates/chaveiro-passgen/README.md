# chaveiro-passgen

Random passwords from character classes: lowercase, uppercase, digits and Bitwarden's
symbols, optionally without the look-alike characters `l`, `I`, `O`, `0` and `1`.

Every password that fits the rules is equally likely. Characters are drawn uniformly by
rejection sampling, and a draw that misses a chosen class is thrown away whole. The
character sets are Bitwarden's, so a password made here passes the same rules there.

The caller brings the RNG, which should be the operating system's. The only dependencies
are `rand_core` and `zeroize`, and the password comes back in a `Zeroizing<String>`.

```rust
use chaveiro_passgen::{PasswordRules, generate_password};

let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
let rules = PasswordRules { length: 24, avoid_ambiguous: true, ..PasswordRules::default() };
let password = generate_password(&rules, &mut rng)?;
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
