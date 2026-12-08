<h1 align="center">Himmelcloak</h1>

<p align="center">
  <b>Keycloak sign-in for Linux, right at the terminal. No browser required.</b>
</p>

<p align="center">
  <a href="https://github.com/aidangarske/himmelcloak/actions/workflows/ci.yml"><img src="https://github.com/aidangarske/himmelcloak/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue" alt="License: GPL-3.0-or-later"></a>
  <img src="https://img.shields.io/badge/language-Rust-orange" alt="Written in Rust">
</p>

---

## Synopsis

Many organizations run [Keycloak](https://www.keycloak.org/), an open-source
identity server, so people have one account with multi-factor authentication
(MFA) for all of their web apps. Linux machines are the gap. A console or SSH
login has no web browser, so it cannot show Keycloak's login pages, and the
usual workarounds each give something up:

- **Separate local Linux passwords** are not shut off when someone's Keycloak
  account is disabled.
- **Keycloak's password-only shortcut** (the Direct Access Grant) skips the MFA
  steps an organization set up, and many administrators turn it off.
- **Browser-based device logins** need a second device to finish signing in.

**Himmelcloak** is a standalone Rust library and set of Linux components that
walk through Keycloak's own login steps at the terminal. It reads each login
page, asks the user the same question Keycloak would (username, password,
one-time code, and later security keys), and posts the answers back. It works
with an unmodified Keycloak server, with no plugins to install, so a Linux
login follows the same accounts and MFA rules as every other app.

HTTPS uses TLS 1.3 through libcurl and wolfSSL, and cryptography such as
ID-token signature checks uses the official `wolfssl-wolfcrypt` crate.

### Built with

<p>
  <a href="https://www.keycloak.org/"><img src="https://img.shields.io/badge/Keycloak-identity%20server-4D4D4D?logo=keycloak&logoColor=white" alt="Keycloak"></a>
  <a href="https://openid.net/developers/how-connect-works/"><img src="https://img.shields.io/badge/OpenID%20Connect-sign--in%20protocol-F78C40?logo=openid&logoColor=white" alt="OpenID Connect"></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Rust-language-000000?logo=rust&logoColor=white" alt="Rust"></a>
  <a href="https://www.wolfssl.com/"><img src="https://img.shields.io/badge/wolfSSL-TLS%201.3%20and%20wolfCrypt-A5161A" alt="wolfSSL"></a>
  <a href="https://curl.se/libcurl/"><img src="https://img.shields.io/badge/libcurl-HTTPS-073551?logo=curl&logoColor=white" alt="libcurl"></a>
  <a href="https://www.kernel.org/"><img src="https://img.shields.io/badge/Linux-PAM%20and%20NSS-FCC624?logo=linux&logoColor=black" alt="Linux"></a>
  <a href="https://www.docker.com/"><img src="https://img.shields.io/badge/Docker-test%20environment-2496ED?logo=docker&logoColor=white" alt="Docker"></a>
  <a href="https://github.com/features/actions"><img src="https://img.shields.io/badge/GitHub%20Actions-CI-2088FF?logo=githubactions&logoColor=white" alt="GitHub Actions"></a>
  <a href="https://www.atlassian.com/software/jira"><img src="https://img.shields.io/badge/Jira-planning-0052CC?logo=jira&logoColor=white" alt="Jira"></a>
</p>

### Project status

| Area | Status |
| --- | --- |
| OIDC discovery, PKCE, code exchange, refresh, revocation, userinfo | Working |
| Native login flow: password, one-time code (TOTP/HOTP) with device choice, "Try another way" | Working |
| ID-token verification with wolfCrypt | Working |
| AES-256-GCM encrypted session cache | Working |
| `himmelcloak-cli test-login`, `config check`, `sync-users`, `clear-state` | Working |
| Group sync from Keycloak to local accounts | Working |
| PAM module for console and SSH login | In progress (CSC 191) |
| NSS module for user lookup | In progress (CSC 191) |
| WebAuthn passkeys, recovery codes, required actions | In progress (CSC 191) |

## Team

Himmelcloak is the CSC 190/191 senior project of **Team Elemental Savages** at
California State University, Sacramento, for our client **David Mulder**.

| Member | Main areas (from our Jira backlog) |
| --- | --- |
| Aidan Garske | Core library, OIDC, wolfSSL/wolfCrypt, WebAuthn |
| Damon Bun | Login-page fetching, classifier, and forms; password flow; token cache |
| Joshua Conklin | PAM module, console and SSH login |
| Kevin Torrecampo | NSS module and group sync; CI pipeline |
| Harrison Barrett | Software authenticator, WebAuthn tests, recovery codes |
| Harman Samra | One-time-code tests, `himmelcloak-cli`, failure cases, install guide |

## How it works

![Himmelcloak architecture: Linux applications call PublicClientApplication,
which uses the OIDC core and the native challenge flow. Both reach stock
Keycloak through libcurl with wolfSSL, and wolfCrypt verifies tokens. Dashed
arrows mark the PAM/SSH integration, which is in progress.](docs/assets/architecture.svg)

A login is a short conversation. Himmelcloak turns each Keycloak page into a
typed `Challenge`, the caller (the CLI today, PAM next) collects an `Answer`,
and the loop repeats until Keycloak issues tokens:

```mermaid
sequenceDiagram
    actor User
    participant Caller as Login prompt<br/>(himmelcloak-cli, PAM)
    participant HC as Himmelcloak
    participant KC as Keycloak

    Caller->>HC: initiate_auth_flow()
    HC->>KC: Authorization request with PKCE (HTTPS, TLS 1.3)
    KC-->>HC: Login page
    loop Until Keycloak is satisfied
        HC-->>Caller: Challenge (Username, Password, OneTimeCode, ...)
        Caller->>User: Prompt (hidden input for secrets)
        User-->>Caller: Typed answer
        Caller->>HC: continue_auth_flow(Answer)
        HC->>KC: Post the form
        KC-->>HC: Next page, or redirect with a code
    end
    HC->>KC: Exchange the code for tokens
    HC->>HC: Verify the ID token signature (wolfCrypt)
    HC-->>Caller: Complete(Tokens)
```

See [Architecture](docs/Architecture.md) for the full design.

### Data model

Himmelcloak has no database. Its data lives in typed Rust values that exist
only for one login, plus an optional encrypted cache file. This diagram shows
how they relate:

```mermaid
erDiagram
    CONFIG ||--o{ AUTH_FLOW : "starts"
    AUTH_FLOW ||--|{ CHALLENGE : "asks"
    CHALLENGE ||--|| ANSWER : "is answered by"
    CHALLENGE ||--o{ OTP_DEVICE : "may list"
    CHALLENGE ||--o{ AUTH_METHOD : "may offer"
    AUTH_FLOW ||--o| TOKENS : "completes with"
    TOKENS ||--o| CACHE_ENTRY : "sealed into"
    IDENTITY_RULES ||--o{ LOCAL_ACCOUNT : "maps a verified claim to"
    TOKENS ||--|| LOCAL_ACCOUNT : "signs in as"

    CONFIG {
        url server_url
        string realm
        string client_id
        url redirect_uri
        path ca_bundle
        duration timeout
    }
    AUTH_FLOW {
        cookie_jar jar "wiped when the flow ends"
        secret pkce_verifier
        secret state
        secret nonce
        instant deadline "30 minutes by default"
    }
    CHALLENGE {
        enum kind "Username, Password, OneTimeCode, RecoveryCode, WebAuthn, ChooseMethod, RequiredAction, Info"
        enum input "Hidden, Visible, None, Form"
    }
    ANSWER {
        enum kind
        secret value "zeroized on drop"
    }
    OTP_DEVICE {
        string id
        string label
    }
    AUTH_METHOD {
        string id
        string label
    }
    TOKENS {
        secret access_token
        secret refresh_token
        secret id_token
        string verified_subject
        string verified_issuer
    }
    CACHE_ENTRY {
        bytes nonce
        bytes ciphertext "AES-256-GCM"
        timestamp expiry
        hash user_hash
    }
    IDENTITY_RULES {
        enum claim "preferred_username, email, sub"
        enum mode "SameName, Explicit"
    }
    LOCAL_ACCOUNT {
        string name
    }
```

## Gallery

Our CSC 190 showcase poster, a prototype of the finished product's story:

![Himmelcloak project poster showing the problem statement, a four-step login
diagram, the summary of work, a terminal demo, community impact, and
background.](docs/assets/poster.png)

## Developer instructions

### Quick start

You need Docker with Compose v2 (or Podman, with `CONTAINER=podman`),
`make`, and the `openssl` command-line tool.
Nothing else is installed on your machine; Linux and macOS both work.

```sh
git clone https://github.com/aidangarske/himmelcloak.git
cd himmelcloak
make help    # all make options
make         # build every crate
make test    # unit tests, lint, and the live Keycloak login suite
make demo    # log in to a real Keycloak with the CLI and show the server's events
make linux-test   # boot a disposable Linux system and check PAM, SSH, and the recovery account
make clean   # stop Keycloak and remove the test containers
```

The first run takes several minutes because it compiles wolfSSL and curl into
the build image. Later runs reuse that image and rebuild only changed Rust code.

### Try the demo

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
rejection.

### Other Linux distributions

Add `DISTRO=<name>` to supported build and test targets to run them on another Linux distribution. `linux-test` and `linux-shell` always use Debian 12 and reject `DISTRO`:

```sh
make test DISTRO=opensuse-leap-16.0
make demo DISTRO=fedora
make test-distros   # make test on all seven, one after another
```

Supported values are `debian-12`, `ubuntu-24.04`, `opensuse-leap-16.0`,
`opensuse-tumbleweed`, `sle-bci-16.0`, `rockylinux-9`, and `fedora`. Without
`DISTRO`, the build uses the Debian 12 image from `tests/build/Dockerfile`.

### How we work

- Every change starts from a Jira story (`HC-NN`) and goes on its own branch
  named after it, such as `HC-90-token-cache`.
- Commit titles start with the story key, for example `HC-90: refuse an expired cache entry`.
- Each pull request gets a peer review and a core-review sign-off before it merges.
- A feature is done when it has its code, its docs, and a live test against a
  real Keycloak that shows both the success and the rejection path.
- Never put real secrets, passwords, tokens, or cookie values in code, logs,
  test output, or error messages.

See [Getting Started](docs/Getting-Started.md), [Project Structure](docs/Project-Structure.md),
and [Contributing](CONTRIBUTING.md) for more.

> **Coming in CSC 191:** a contributor guide for new Keycloak page types and
> factors, and setup notes for the PAM and NSS modules on a developer machine.

## Testing

`make test` runs everything CI runs: formatting, clippy, unit tests, and a live
login suite against a real Keycloak in Docker. The live suite covers password
and one-time-code logins, HOTP, WebAuthn with a virtual passkey, refresh and
revocation, replayed and expired codes, certificate rejection, and group sync.

Every pull request runs:

- formatting, lint, unit tests, and the supply-chain license and advisory gate
- the live login suite against Keycloak stable (required) and nightly (reported)
- builds and tests on 7 Linux distributions

See [Testing](docs/Testing.md) and [CI](docs/CI.md) for details.

> **Coming in CSC 191** (from our Jira plan):
>
> - Console login through PAM on a VM text console (HC-43, Sprint 6)
> - SSH keyboard-interactive login with NSS (HC-46, Sprint 7) and OpenSSH version tests (HC-48, Sprint 9)
> - A coverage gate in CI (HC-59, Sprint 7) and a Keycloak version matrix (HC-60, Sprint 8)
> - End-to-end PAM, NSS, and sshd login proof on Debian and Ubuntu (HC-348)

## Deployment

Himmelcloak is not released yet. Today you build it from source with `make`
and try it with `himmelcloak-cli` against the bundled test Keycloak.

> **Coming in CSC 191** (placeholder):
>
> - Publish the library to crates.io (HC-18, Sprint 7)
> - An install and remove guide for the PAM and NSS modules (HC-84, Sprint 9)
> - Packages for Linux distributions, starting with openSUSE (HC-92, backlog)
> - Step-by-step setup for a production Keycloak realm and client

## Timeline

Our Jira backlog plans CSC 191 as five two-week sprints, each estimated at
24 to 26 story points (122 in total) across the six team members. Three
checkpoints and a release candidate mark the key milestones.

```mermaid
gantt
    title CSC 191 plan (from Jira)
    dateFormat YYYY-MM-DD
    axisFormat %b %d
    section Sprints
    S5 Classifier, PAM wiring, NSS reader      :s5, 2027-01-25, 14d
    S6 Console login, recovery codes           :s6, 2027-02-08, 14d
    S7 SSH login, passkeys in CI, coverage     :s7, 2027-02-22, 14d
    S8 Edge cases to Priority 1 complete       :s8, 2027-03-08, 14d
    S9 OpenSSH tests, install guide, polish    :s9, 2027-03-29, 14d
    section Milestones
    M5 OTP, console, NSS                       :milestone, m5, 2027-02-21, 0d
    M6 Priority 1 complete                     :milestone, m6, 2027-03-21, 0d
    Release candidate tagged                   :milestone, rc, 2027-04-11, 0d
    M7 Final delivery                          :milestone, m7, 2027-05-20, 0d
```

| Sprint | Dates | Goal | Key stories | Points |
| --- | --- | --- | --- | --- |
| **S5** | Jan 25 – Feb 7, 2027 | Recognize every login step, wire PAM to the login engine, build the NSS reader, start WebAuthn | HC-21 page classifier for every step, HC-42 PAM module connected, HC-52 NSS reader, HC-76 code tests, HC-26 WebAuthn origin binding, HC-94 profile and terms | 26 |
| **S6** | Feb 8 – Feb 21 | Prove console login through PAM; recovery codes | HC-43 console login on a VM text console, HC-24 console form submission, HC-70 recovery-code slice, HC-53 NSS hardening, HC-77 clock skew and reused codes, HC-27 WebAuthn assertion posting | 24 |
| **S7** | Feb 22 – Mar 7 | SSH login, more login steps, passkeys in CI | HC-46 SSH keyboard-interactive login with NSS, HC-32 identity-first login and update-password, HC-28 passkey sign-in in CI, HC-59 coverage gate, HC-18 publish to crates.io | 24 |
| **S8** | Mar 8 – Mar 21 | Close edge cases to reach Priority 1 feature-complete | HC-44 PAM edge cases, HC-47 SSH edge cases, HC-60 Keycloak version matrix, HC-68 user verification and multiple credentials, HC-35 account-state edge cases | 24 |
| **S9** | Mar 29 – Apr 11 | Harden and document for delivery | HC-48 OpenSSH version tests, HC-84 install/remove guide, HC-61 image caching and nightly schedule, remaining password, theme, and WebAuthn edge cases | 24 |

| Milestone | Due | Exit criterion |
| --- | --- | --- |
| **M5** OTP, console, NSS | Feb 21, 2027 | One-time-code login works, PAM console login succeeds on a VM text console, and the NSS module resolves the allowed Keycloak group |
| **M6** Priority 1 complete | Mar 21, 2027 | SSH login works with NSS, passkey sign-in works in CI with the software authenticator, the 100% line and function coverage gate is enforced, and every Priority 1 feature is complete |
| Release candidate | Apr 11, 2027 | A release candidate is tagged at the end of Sprint 9 |
| **M7** Final delivery | May 20, 2027 | Edge-case suites complete, Himmelcloak published to crates.io, install guide written, and a final demonstration and handoff to our client |

If we finish early, Sprint 9 picks up Priority 2 work, starting with USB
security keys (HC-85).

<details>
<summary>What we finished in CSC 190 (Fall 2026)</summary>

| Sprint | Dates | Highlights |
| --- | --- | --- |
| S1 | Oct 5 – Oct 19, 2026 | Requirements in Jira, workspace and HTTPS transport, OIDC discovery, page fetching and cookie jar, PAM skeleton, CI with a Keycloak test container |
| S2 | Oct 19 – Nov 2 | PKCE and code exchange, page classifier for password and code pages, NSS sync reads the allowed group, CLI skeleton |
| S3 | Nov 2 – Nov 16 | Form submission, NSS sync writes local files, PAM conversation and config, `himmelcloak-cli test-login` |
| S4 | Nov 14 – Nov 30 | Password page handling, one-time-code handler with device choice, disposable Linux test systems, encrypted token cache, CLI tests |

CSC 190 milestones: **M1** backlog and sprint forecast (Oct 18), **M2**
prototype and first code (Nov 1), **M3** CLI password login (Nov 29), and
**M4** a live command-line password login at the Fall Senior Project Showcase
(Dec 11).

</details>

## Documentation

The version-controlled pages in [`docs/`](docs/) are the primary documentation:

- [Getting Started](docs/Getting-Started.md)
- [Architecture](docs/Architecture.md)
- [Development Plan](docs/Development-Plan.md)
- [API Reference](docs/API-Reference.md)
- [Testing](docs/Testing.md)
- [Project Structure](docs/Project-Structure.md)
- [Licensing](docs/Licensing.md)

For security issues, follow the [Security Policy](SECURITY.md) instead of
opening a public issue.

## License

Himmelcloak is licensed under the [GNU General Public License v3.0 or later](LICENSE)
(GPL-3.0-or-later). See [Licensing](docs/Licensing.md) for why and for dependency terms.
