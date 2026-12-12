# Signing the macOS release

For the maintainer. The release workflow signs `Chaveiro.app` with a Developer ID and
notarizes the `.dmg`. It needs the secrets below and nothing else from Apple. Without them
it builds the same files signed ad hoc, and a pull request never signs, whatever is set.

## Secrets

Add them under Settings > Secrets and variables > Actions of the repository. Base64
values come from `base64 -i <file>`; `base64 -i <file> | gh secret set <NAME>` sets one
without it touching the clipboard.

| Secret | What it holds |
| --- | --- |
| `APPLE_DEVELOPER_ID_P12_BASE64` | The Developer ID Application certificate and its private key, exported from Keychain Access as a `.p12`, in base64. |
| `APPLE_DEVELOPER_ID_P12_PASSWORD` | The password chosen on that export. |
| `APPLE_TEAM_ID` | The ten-character team identifier, from the membership page of the account. |
| `APPLE_PROVISIONING_PROFILE_BASE64` | A Developer ID provisioning profile for the app ID `io.github.juliopolycarpo.chaveiro`, with Keychain Sharing enabled, in base64. Optional: without it the app is signed without the keychain entitlement and keeps the login keychain. |
| `APPLE_NOTARY_KEY_ID` | The key identifier of an App Store Connect API key (Users and Access > Integrations > Team Keys, access Developer). |
| `APPLE_NOTARY_ISSUER_ID` | The issuer identifier shown above that list. |
| `APPLE_NOTARY_KEY_P8_BASE64` | The `.p8` private key of that key, in base64. Apple lets you download it once. |

With `APPLE_DEVELOPER_ID_P12_BASE64` set, a `v*` tag or a manual run of the release workflow
signs. The notary secrets decide whether it notarizes: signed and not notarized is
reported as a warning and Gatekeeper then warns on the image. A manual run
(`gh workflow run release.yml`) keeps the files as workflow artifacts and drafts nothing, so
it is the way to try the secrets before a tag.

## What the pipeline does

1. `packaging/macos/import-certificate.sh` puts the certificate in a temporary keychain,
   `remove-certificate.sh` deletes it at the end of the job.
2. `.github/scripts/macos-bundle.sh` assembles the bundle, embeds the provisioning profile
   when there is one and the property list `SMAppService` registers the agent from, and calls
   `packaging/macos/sign-app.sh`: every program, then the app, with the hardened runtime and
   a secure timestamp. With a profile, each also carries
   `packaging/macos/chaveiro.entitlements`: `keychain-access-groups`
   `<TeamID>.io.github.juliopolycarpo.chaveiro`, and the two identifiers that go with it.
   Those entitlements are restricted, which is why they are signed in only with a profile.
3. `packaging/macos/make-dmg.sh` makes the image and signs it, and
   `packaging/macos/notarize.sh` sends it to `notarytool submit --wait`, then staples the
   image and the app. The archive is made from the stapled app.
4. The smoke test mounts the image, checks the signature and, when notarized, asks
   `spctl` and `stapler validate`. It also runs every program from the signed bundle: a
   program macOS refuses to start fails the job before a release is drafted.

## What CI checks and what only a Mac can

The `macos-bundle` job runs steps 1 to 3 with a self-signed certificate named like a
Developer ID one and a stand-in profile: the import, the signing, the entitlements, the
image. The decisions in the code (which keychain, which autostart mechanism, how a status
reads) are unit tests against fakes. Four things cannot run without the account, so check
them once on a Mac with the first signed build:

- **Launch.** Every program starts from the signed bundle. Reports on Developer ID builds
  say macOS honours an embedded profile for the bundle's main executable only, and kills a
  nested program that claims `keychain-access-groups` with `Killed: 9`. If
  `chaveiro-agent --version` is killed (the smoke test fails on the Apple silicon runner
  before that), the agent needs a helper bundle of its own with a profile; until then, set
  no `APPLE_PROVISIONING_PROFILE_BASE64`.
- **Keychain.** `chaveiro status` names "macOS data protection Keychain" when the agent
  carries the entitlement, and "macOS login Keychain" when it does not. After
  `chaveiro vault login`, `security find-generic-password -s chaveiro` finds nothing in the
  login keychain. Upgrading from a build with items in the login keychain moves them on the
  first read; macOS may ask once to let the new signature read them, and an answer of Deny
  makes that read fail until the item is removed or allowed.
- **Start at login.** `chaveiro autostart enable` from `/Applications/Chaveiro.app` says the
  agent needs approval; allow Chaveiro in System Settings > General > Login Items, run
  `chaveiro autostart`, log out and in. `launchctl print
  gui/$(id -u)/io.github.juliopolycarpo.chaveiro.bundled-agent` shows the job. Check that
  `chaveiro autostart disable` leaves a running agent running: `SMAppService` may stop it.
- **Gatekeeper.** `spctl --assess --type execute --verbose /Applications/Chaveiro.app` and
  opening the downloaded `.dmg` in a browser-quarantined state.
