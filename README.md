# Himmelcloak

Native, no-browser Keycloak login for the Linux command line.

## Synopsis

Himmelcloak brings fully native [Keycloak](https://www.keycloak.org/) login to
Linux. The goal is for a Linux machine's own console and SSH login to check
users against Keycloak, with the same accounts and MFA as their web apps, and
with no browser, no Keycloak server plugin, and no other Linux login provider.
It is a sister project to
[Himmelblau](https://github.com/himmelblau-idm/himmelblau), which does the same
for Microsoft Entra ID.

At its core is a standalone Rust library. PAM and NSS modules connect it to the
system login, and `himmelcloak-cli` tests logins and syncs users. The library
uses Keycloak's standard OIDC APIs where they cover a login. For steps Keycloak
normally shows on its browser login pages, such as one-time codes, a native
flow driver reads each page and prompts for the answer.

Today it supports OIDC discovery, password and one-time-code logins, ID-token
verification, refresh, revocation, and userinfo, all usable through
`himmelcloak-cli`. The PAM and NSS modules for console and SSH login, WebAuthn,
and recovery codes are in progress for CSC 191. HTTPS runs on
[wolfSSL](https://www.wolfssl.com/) through libcurl, and cryptography uses the
official [`wolfssl-wolfcrypt`](https://crates.io/crates/wolfssl-wolfcrypt)
crate.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
  <img alt="Architecture: applications, himmelcloak-cli, and the PAM module call PublicClientApplication, which uses the OIDC core and the native login flow. The CLI also clears the token cache and syncs users through the group reader. The library reaches stock Keycloak through libcurl with wolfSSL and uses wolfCrypt for its cryptography. Dashed boxes mark the PAM and NSS modules, which are in progress." src="docs/assets/architecture.svg">
</picture>

Himmelcloak is the CSC 190/191 senior project of Team Elemental Savages at
Sacramento State.

## Developer instructions

Himmelcloak is a plain Makefile project. `make` drives every build, test, and
demo, and each one runs inside Docker or Podman containers, so building and
testing work the same on every machine.

You need Docker with Compose v2 (or Podman, with `CONTAINER=podman`),
`make`, and the `openssl` command-line tool.
Nothing else is installed on your machine; Linux and macOS both work.

```sh
git clone https://github.com/aidangarske/himmelcloak.git
cd himmelcloak
make help    # all make options
make         # build every crate
make test    # every test: unit, lint, live Keycloak suite, PAM, NSS, and the Linux test system
make demo    # log in to a real Keycloak with the CLI and show the server's events
make linux-test   # boot a disposable Linux system and check PAM, SSH, and the recovery account
make clean   # stop Keycloak and remove the test containers
```

Add `DISTRO=<name>` to supported build and test targets to run them on another Linux distribution. `linux-test` and `linux-shell` always use Debian 12 and reject `DISTRO`:

```sh
make test DISTRO=opensuse-leap-16.0
make demo DISTRO=fedora
make test-distros   # make test on all seven, one after another
```

Supported values are `debian-12`, `ubuntu-24.04`, `opensuse-leap-16.0`,
`opensuse-tumbleweed`, `sle-bci-16.0`, `rockylinux-9`, and `fedora`. Without
`DISTRO`, the build uses the Debian 12 image from `tests/build/Dockerfile`.

The first run takes several minutes because it compiles wolfSSL and curl into
the build image. Later runs reuse that image and rebuild only changed Rust code.

`make demo` prints the distribution and the curl build (`libcurl ... wolfSSL/...`),
then prompts for a login. Pick the login method with `METHOD=`:

```sh
make demo                       # alice, password only (the default)
make demo METHOD=totp           # bob, password plus a code from your phone
make demo METHOD=totp-devices   # carol picks one of two code devices, then enters its code
make demo METHOD=list           # list the methods
```

Every fixture user's password is `correct-horse-battery-staple`. The TOTP methods
print a QR code to scan once with your phone; see
[Phone one-time-code demo](docs/Getting-Started.md#phone-one-time-code-demo) for
the iPhone and authenticator-app steps. A wrong password or code shows the
rejection. `make test` also covers HOTP, WebAuthn
with a virtual passkey, refresh and revocation, replayed and expired codes,
certificate rejection, and group sync, all against the same Keycloak.

See [Getting Started](docs/Getting-Started.md) and [Testing](docs/Testing.md)
for prerequisites, configuration, make options, and CI behavior.
For the root-only allowed-group reader, see [Group sync](docs/Getting-Started.md#group-sync).

See [Project Structure](docs/Project-Structure.md), [API Reference](docs/API-Reference.md),
and [Contributing](CONTRIBUTING.md) to work on the code.

## Testing

Run every test with one command:

```sh
make test
```

| Test | Command | What it checks |
| --- | --- | --- |
| Unit and integration | `make unit` | Library, CLI, PAM, and NSS code, including the root-only `clear-state` tests |
| Lint | `make lint` | rustfmt and Clippy, as CI runs them |
| Live Keycloak suite | `make test-live` | Real logins against Keycloak in Docker: passwords, one-time codes, HOTP, WebAuthn with a virtual passkey, refresh and revocation, replayed and expired codes, certificate rejection, and group sync |
| PAM module | `make pam-smoke` | Loads the PAM module in a container |
| NSS module | `make nss-smoke` | Loads the NSS module with a test `nsswitch.conf`, in the build container |
| Linux test system | `make linux-test` | Boots a disposable Debian 12 system and checks PAM, SSH, and the recovery account |

With `DISTRO` set, `make test` skips the Linux test system, which always uses
Debian 12. `make test-distros` runs `make test` on all seven supported
distributions.

Every pull request also runs Keycloak nightly, the same tests under Podman, a
job for each of the seven distributions and feature sets, a cargo-deny license
and advisory check, and CodeQL. Builds against the latest and development
versions of wolfSSL and curl run on every merge to `main`, every week, and on
pull requests that change dependencies or the native build. Three checks must
pass to merge: `Rust format, Clippy, unit tests`, `Keycloak stable login`, and
`Supply-chain licenses and advisories`. See [Testing](docs/Testing.md) and
[CI](docs/CI.md).

## Deployment

Himmelcloak is open source under GPL-3.0-or-later, so anyone can build and use
it today. There is no tagged release or crates.io package yet, so it is built
from source.

- **Library:** Rust applications can depend on the `himmelcloak` crate from
  this repository. It needs libcurl built with wolfSSL; on Linux, `make native`
  builds both (see [Native Linux build](docs/Getting-Started.md#native-linux-build)).
- **CLI:** `make local-build` builds `himmelcloak-cli` on a Linux host. It reads
  `himmelcloak.toml` from the current directory; see
  [CLI administration](docs/Getting-Started.md#cli-administration) for
  `config check`, `test-login`, and `sync-users`.
- **PAM and NSS modules:** in progress and not ready for production logins yet.

## Data model

Himmelcloak has no database. This shows how the main types relate during a
login. Tokens can be saved in an encrypted cache file.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/erd-dark.svg">
  <img alt="Entity relationship diagram: Config starts an AuthFlow. An AuthFlow asks one or more Challenges, each answered by an Answer, and ends with Tokens. The TokenCache seals Tokens. Tokens sign in as a LocalAccount, and IdentityRules map Keycloak claims to local accounts." src="docs/assets/erd.svg">
</picture>

## Prototype

Our CSC 190 showcase poster:

![Himmelcloak showcase poster with the problem statement, a four-step login
diagram, a terminal demo, and the project background.](docs/assets/poster.png)

## Timeline

CSC 191 is five two-week sprints planned in Jira, 122 story points in total.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/timeline-dark.svg">
  <img alt="CSC 191 plan: S5 Jan 25 to Feb 7, S6 Feb 8 to Feb 21 ending at M5, S7 Feb 22 to Mar 7, S8 Mar 8 to Mar 21 ending at M6, S9 Mar 29 to Apr 11 ending at the release candidate, and M7 final delivery on May 20." src="docs/assets/timeline.svg">
</picture>

Each row lists the main user stories from our Jira backlog, linked to their
GitHub issues. Everything still planned is tracked as open issues under the
Sprint 5 to Sprint 9 [milestones](https://github.com/aidangarske/himmelcloak/milestones).

| Sprint | Dates (2027) | Key stories | Points | Milestone |
| --- | --- | --- | --- | --- |
| [S5](https://github.com/aidangarske/himmelcloak/milestone/12) | Jan 25 to Feb 7 | Classifier for every login step ([HC-21](https://github.com/aidangarske/himmelcloak/issues/28)), PAM wired to the login engine ([HC-42](https://github.com/aidangarske/himmelcloak/issues/56)), NSS reader ([HC-52](https://github.com/aidangarske/himmelcloak/issues/71)) | 26 | |
| [S6](https://github.com/aidangarske/himmelcloak/milestone/13) | Feb 8 to Feb 21 | Console login through PAM ([HC-43](https://github.com/aidangarske/himmelcloak/issues/58)), recovery codes ([HC-70](https://github.com/aidangarske/himmelcloak/issues/94)) | 24 | M5: OTP, console, NSS |
| [S7](https://github.com/aidangarske/himmelcloak/milestone/14) | Feb 22 to Mar 7 | SSH login with NSS ([HC-46](https://github.com/aidangarske/himmelcloak/issues/62)), passkey sign-in in CI ([HC-28](https://github.com/aidangarske/himmelcloak/issues/37)), coverage gate ([HC-59](https://github.com/aidangarske/himmelcloak/issues/80)), crates.io release ([HC-18](https://github.com/aidangarske/himmelcloak/issues/23)) | 24 | |
| [S8](https://github.com/aidangarske/himmelcloak/milestone/15) | Mar 8 to Mar 21 | PAM and SSH edge cases ([HC-44](https://github.com/aidangarske/himmelcloak/issues/59), [HC-47](https://github.com/aidangarske/himmelcloak/issues/63)), Keycloak version matrix ([HC-60](https://github.com/aidangarske/himmelcloak/issues/81)) | 24 | M6: Priority 1 complete |
| [S9](https://github.com/aidangarske/himmelcloak/milestone/16) | Mar 29 to Apr 11 | OpenSSH version tests ([HC-48](https://github.com/aidangarske/himmelcloak/issues/65)), install and removal guide ([HC-84](https://github.com/aidangarske/himmelcloak/issues/115)) | 24 | Release candidate |
| | May 20 | Final demo and handoff to our client | | M7: Final delivery |

<details>
<summary>What we finished in CSC 190 (Fall 2026)</summary>

| Sprint | Dates (2026) | Highlights |
| --- | --- | --- |
| S1 | Oct 5 to Oct 18 | Requirements in Jira, workspace and HTTPS transport, OIDC discovery, page fetching and cookie jar, PAM skeleton, CI with a Keycloak test container |
| S2 | Oct 19 to Nov 1 | PKCE and code exchange, page classifier for password and code pages, NSS sync reads the allowed group, CLI skeleton |
| S3 | Nov 2 to Nov 15 | Form submission, NSS sync writes local files, PAM conversation and config, `himmelcloak-cli test-login` |
| S4 | Nov 16 to Nov 29 | Password page handling, one-time-code handler with device choice, disposable Linux test systems, encrypted token cache, CLI tests |

Milestones: M1 backlog and sprint forecast (Oct 18), M2 prototype and first
code (Nov 1), M3 CLI password login (Nov 29), and M4 a live command-line
password login at the Fall Senior Project Showcase (Dec 11).

</details>

See the [Development Plan](docs/Development-Plan.md) for how the work is owned
and reviewed.

## Documentation

- [Getting Started](docs/Getting-Started.md)
- [Architecture](docs/Architecture.md)
- [Development Plan](docs/Development-Plan.md)
- [API Reference](docs/API-Reference.md)
- [Testing](docs/Testing.md) and [CI](docs/CI.md)
- [Project Structure](docs/Project-Structure.md)
- [Licensing](docs/Licensing.md)

Report security issues through the [Security Policy](SECURITY.md), not a public
issue.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE) and [Licensing](docs/Licensing.md).
