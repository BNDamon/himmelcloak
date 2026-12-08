# Keycloak test oracle

The integration suite authenticates against an unmodified Keycloak container. Compose imports
`tests/keycloak/realm-export.json`, which has public OIDC clients and disposable `alice` and `passkey-test`
users. A generated test CA signs the HTTPS certificate for the `keycloak.test`
Compose network alias.
The cache test uses its own `cache-test` account so its refresh and revocation
checks can run alongside the login tests that use `alice`.

The realm also contains disposable one-time-code fixture users. `bob` has a
30-second, 6-digit SHA-1 TOTP credential. `carol` has an 8-digit SHA-256 TOTP
credential and a SHA-1 HOTP credential. `dave` has a SHA-1 HOTP-only credential
so the live suite can exercise direct-grant HOTP login. Their fixed Base32 test
secrets exist only for local and CI testing. The live suite verifies accepted
and rejected TOTP codes for Bob and Carol, plus accepted and rejected HOTP codes
for Dave, all through the direct grant. Through the native one-time-code page,
it signs in Bob, has Carol choose her authenticator app from her two devices,
and checks that a wrong code fails the login. The CLI live test drives the
hidden code prompt and the device menu through a terminal. After changing `tests/keycloak/realm-export.json`, run
`make test-live` to rebuild the temporary Keycloak realm.

Run `make test-live` for the moving `latest` Keycloak image or set `KEYCLOAK_IMAGE` to another tag.
Each local run recreates the Keycloak container so realm import uses the current fixture.
Run `make clean` afterward to remove the test server and its state. `make test`
runs the unit tests, lint, and this suite, removes the containers itself, then
runs the PAM and NSS smoke tests and the disposable Linux test system.
Add `CONTAINER=podman` to any of these targets to run them with Podman instead
of Docker; [Getting Started](Getting-Started.md) lists what Podman needs.
On x86-64 Linux, add `TESTER_CACHE=ghcr.io/aidangarske/himmelcloak-ci` to pull
the tester image CI uses instead of building wolfSSL and curl.

Run `tests/keycloak/run.sh --verbose` (or `make test-live-verbose`) to see
Himmelcloak's client steps and Keycloak's `LOGIN`/`LOGIN_ERROR` and
`CODE_TO_TOKEN`/`CODE_TO_TOKEN_ERROR` event lines.
The trace reports outcomes and subjects but never prints passwords or tokens.
CI enables the same client trace and server event output for each live run.

The live tests are ignored by a plain `cargo test` and require `KEYCLOAK_URL`
and `KEYCLOAK_CA`; the Compose tester sets both and runs them with `--ignored`.
`browser_free_password_login` in `tests/live_keycloak.rs` drives a whole login
through the public API (`initiate_auth_flow` and `continue_auth_flow`) on the
realm's `himmelcloak-browser-only` client: Keycloak first refuses the password
grant for it, then alice signs in by answering username and password, signs in
again with a login hint that skips the username, and a wrong password ends the
login as `Failed` with Keycloak's message.
`cli_test_login_completes_a_password_login_end_to_end` in
`crates/himmelcloak-cli/tests/live_keycloak.rs` runs the real `himmelcloak-cli test-login`
binary in a pseudo-terminal on the same client: alice's username and password at its prompts
print `login succeeded` and exit 0, a wrong password prints `login failed` and exits 1, and
neither run prints the password, a token, or a `himmelcloak:` trace line.
`cli_test_login_verbose_traces_each_step_without_secrets` runs the same logins with `--verbose`:
the trace must name discovery, TLS 1.3, the PKCE challenge, the password page, the posted field
names, the callback, and the ID-token signature and claim checks, and a wrong password must show
that Keycloak rejected the answer, without its message. Neither run may print the password, a
token, or a query value.
With `HIMMELCLOAK_TEST_VERBOSE=1`, which `make test-live-verbose` and the Keycloak matrix in CI
set, the library's live scenarios and the CLI's one-time-code test also run with
the client trace on, so every step it prints is exercised against each Keycloak release.
The suite runs `cargo test --workspace --features webauthn-virtual --lib --test live_keycloak -- --ignored`,
so it also runs every workspace crate's `live_keycloak` tests and the library's live scenarios in
`src/flow/live.rs`. Those cover the pieces
underneath the public API, such
as submitting the login form: a correct password reaches the registered callback
with a code, and a wrong one returns the login page. The code exchange scenario
redeems that code for tokens that pass the ID token checks, and a code Keycloak
never issued is rejected. They log in through the
realm's `himmelcloak-browser-only` client, which has direct grants disabled. The
completion scenario first confirms Keycloak refuses the password grant for that
client, then completes the login at the callback, so it proves the browser-free
flow works without the password grant. It then redeems the same code again with
the login's own verifier and nonce, which Keycloak refuses and answers by
revoking the session the code created. The expiry test signs in to the separate
`himmelcloak-code-expiry` realm, waits 20 seconds, and checks that Keycloak
rejects its 10-second code. The other live tests have 60 seconds to redeem a
code, so a slow CI runner can still finish a valid login.
CI runs the same test against the latest stable release tag and the `nightly`
development image on pushes to main/release branches, every PR, and manual dispatch.
Each login job resolves and records its own image digest. Nightly image resolution,
startup, and test failures produce a failed optional check, warning, and job summary
without cancelling stable login. Stable failures remain blocking. See [CI gates and runtime baseline](CI.md).
The separate native dependency matrix resolves current stable and development
refs to commit IDs before building wolfSSL and curl. The standard image uses
the wolfSSL and curl release commits pinned in `scripts/build-native.sh`. The image records
both refs and commits in `/opt/himmelcloak-native/.himmelcloak-refs`.
The dependency build disables wolfSSL's example and test executables; it builds
the library with all features and retains compiler warning checks. The compatibility
matrix still builds Himmelcloak against each dependency pair and runs its tests.
The native cache stamp includes this build mode. Existing native prefixes need a
fresh `NATIVE_PREFIX` or a rebuild when their stamp does not match.
Each new login factor must add a live scenario before its feature is treated as
complete.

The page fixtures come from `tests/keycloak/capture-pages.sh` against the Keycloak
release in `tests/fixtures/keycloak/KEYCLOAK_VERSION`, in the `base` and
`keycloak.v2` themes. `nightly/login-otp-devices.html` is Keycloak nightly's
device page, whose device radios are named through `aria-labelledby`.
The release method-selection fixtures preserve that release's stock form
structures with fixed execution IDs and abbreviated surrounding markup. The
nightly selector fixture covers the current `base` theme's card-local form
lookup. Navigation fixtures add the release's separate "try another way" form
to the captured login and OTP pages.

The challenge/answer contract is unit-tested without a server in `src/client.rs`
and `src/flow/driver.rs`. Stub factor handlers drive recorded Keycloak pages
from `tests/fixtures/keycloak` through a username, password, and one-time-code
login to `Complete` with verified tokens. Every rejection path ends the login
before anything more is sent: a wrong answer at each step, an ended or idle
login, a time limit reached between challenges or during a request, pages and
redirects the login cannot follow, a non-200 page, another client continuing
the login, a failing handler, and a step abandoned mid-request.

Method-selection fixtures cover the stock `base` submit buttons and
`keycloak.v2` per-method forms, plus the current `base` theme's closest-card
form binding. Unit tests switch from an unfinished prompt to
the chooser, select a password or OTP method, and complete the login with
verified tokens through the existing handlers. They check exact request bodies,
preserved login state, unknown and stale execution IDs, malformed forms,
session/action binding, and refused navigation after expiry or cancellation.
CLI pseudo-terminal tests in `crates/himmelcloak-cli/src/test_login_method_switch_tests.rs`
run the production conversation loop with scripted client replies during normal
`cargo test`. They enter a username, request another way, choose an offered
password or OTP method, and complete it while checking prompt order, the exact
submitted answers, and hidden input. Separate conversations switch back to an
already submitted factor and verify that no second secret or navigation prompt
appears and the login is cancelled.

The disposable `himmelcloak-method-choice` client uses a separate flow with
password followed by enrolled OTP/WebAuthn alternatives. Its `method-choice`
user has both credentials. The ignored live scenario
`live_method_selection_returns_to_the_code_factor_and_completes_login` opens
the chooser from the OTP page, selects the offered OTP execution, and finishes
through the normal OTP handler with verified tokens and the expected identity.
It runs with the existing live-suite commands when `password` and `totp` are
enabled.

The exact Cargo versions remain in `Cargo.lock` for reproducible builds.
Dependabot checks Cargo and GitHub Actions updates weekly, while the resolver
workflows expose new native and Keycloak releases immediately.

## Seeded WebAuthn credential

The `himmelcloak-webauthn` client binds a separate test flow that requires a
password followed by WebAuthn. The `passkey-test` user has a preloaded public
credential in `realm-export.json`; this seeded-credential scenario requires no
registration. Existing password-only clients retain their flows.

`software-credential.json` contains the matching disposable P-256 test key
(private scalar 1, the standard generator point), credential ID, and RP ID
`keycloak.test`. This deliberately public key material must never be used for
real accounts. Its importer is compiled only with `cfg(test)`; production
`SoftwareAuthenticator::new` always generates a fresh credential. The realm
stores only its base64url-encoded COSE public key, with ES256, no attestation,
and an initial counter of zero. A unit test checks that the fixture and realm
credential agree.

`src/flow/live_webauthn.rs` signs the actual server challenge and origin, submits
the assertion, and exchanges the callback code for verified tokens belonging
to `passkey-test`. It checks successful assertions before and after a tampered
signature, which Keycloak must refuse. Its narrow parser is test-only; it does
not implement the public WebAuthn flow driver. The normal live-suite commands
and stable/nightly CI jobs enable `webauthn-virtual` and include this scenario.
Recreate the server before rerunning: Keycloak persists the signature counter,
while a new fixture signer starts at zero.

A separate `fresh_credential_registers_and_signs_in` scenario uses
`passkey-registration`, whose realm entry contains only a password and the
`webauthn-register` required action. The authenticator generates a random key,
returns a `none` attestation object, and posts it with the actual registration
challenge and origin. After exchanging the registration callback for verified
tokens, a new login with a separate cookie jar signs in using that same key and
verifies the returned user's identity. Keycloak must advertise the newly
registered credential ID. No admin API or seeded public key is used for this
scenario. The assertion counter begins at one after registration.
The creation request receives the actual clientDataJSON hash plus the RP and
user entities from the server's options. Required-action redirects immediately
after a form POST reject 307/308 rather than silently changing the method;
redirects after a GET may preserve that GET. Unit tests cover both cases and
the five-redirect boundary: a page reached after the fifth redirect is accepted,
while a sixth redirect is rejected before another request is sent.
Each response is checked against the flow deadline before accepting a page or
following another redirect, and WebAuthn form submissions carry that deadline
to the transport. Unit tests also cover an already expired flow sending no
requests and expiry while waiting for a response preventing further requests.

The existing stable/nightly live commands include this test automatically under
`webauthn-virtual`. Recreate the realm before rerunning: the required action is
removed and the random public key persists in Keycloak after a successful run.
The narrow stock-template parsers are test-only; they do not complete the
production WebAuthn page handler.

For a targeted unit run, including malformed requests and fixture consistency:

```sh
./scripts/with-native.sh cargo test --locked --lib --features webauthn-virtual authenticator::software::tests
```

Malformed-input tests cover empty RP and credential IDs, oversized IDs, and
excessive allow lists, including malformed entries alongside a matching ID.
They also check accepted size boundaries and unchanged counters after failure.
Registration tests cover 65 excluded descriptors and 1024-byte excluded IDs,
the accepted 64-descriptor and 1023-byte boundaries, and a second registration
before any assertion. Rejected requests preserve registration availability;
successful registration consumes it without incrementing the assertion counter.

## Group synchronization

The CLI's ignored `sync_users::tests::live_sync_saves_accounts_and_refuses_root`
test runs the real sync command against the disposable HTTPS group-sync realm.
It checks the saved user/group snapshot, stable IDs across two runs, rejection
of a real Keycloak user named `root`, and rejection of a zero-based UID range.
Rejected syncs must leave the last good snapshot unchanged. The root user is in
a separate `root-rejection` group; the normal allowed-group fixture is unchanged.
Run this test as root only in a disposable test environment:

```sh
HC49_KEYCLOAK_URL=https://localhost:18443 \
HC49_KEYCLOAK_CA=/tmp/himmelcloak-hc49-live/server.crt \
scripts/with-native.sh cargo test --locked -p himmelcloak-cli --lib \
  sync_users::tests::live_sync_saves_accounts_and_refuses_root -- --ignored --exact
```

Use a fresh fixture database to import the added root-rejection user. Compose
and stable/nightly CI now include workspace library tests in the live command
so this scenario runs alongside the existing core login tests. Unit tests cover
UID/name reservations after removal and rename, collisions with local accounts,
concurrent-sync exclusion, symlink rejection, and pre-rename write failures.

Compose also imports `tests/keycloak/hc49-test-realm.json`, a separate disposable
realm with an allowed member, an unrelated member, a read-only service account,
and an account with no read permission. Its secrets are public test values, never
deployment credentials. The normal `make test-live` suite runs
`admin::tests::read_only_service_account_live`: it checks that only the allowed
member is returned, a user-creation attempt with the read-only account gets 403,
and the no-permission account's group read gets 403.

Injected-transport tests in `src/admin.rs` assert exact token and group-only request
paths, the client-credentials form, bearer header, and pagination offsets. They cover
empty/short/full/oversized pages, invalid inputs, query/path injection, malformed or
repeated entries, and authentication/API failures without a list-users fallback.
The CLI library's tests check sync settings and the ownership, permissions, symlink,
empty-secret and size rejection paths. They are included in the existing
`cargo test --locked --workspace --lib` CI command. Other CLI command-parsing tests
remain in its binary target and can be run with `cargo test --locked -p himmelcloak-cli`.

For a dedicated disposable local server instead of Docker, install Java 21 and
unpack a Keycloak distribution. In one terminal run:

```sh
HC49_KEYCLOAK_HOME=/path/to/disposable/keycloak bash tests/keycloak/start-hc49-local.sh
```

The script generates a short-lived localhost certificate and starts the fixture on
loopback port 18443. Use a fresh dedicated installation when changing the fixture:
startup import does not overwrite an existing realm. After it is ready, run:

```sh
HC49_KEYCLOAK_URL=https://localhost:18443 \
HC49_KEYCLOAK_CA=/tmp/himmelcloak-hc49-live/server.crt \
scripts/with-native.sh cargo test --locked -p himmelcloak --lib \
  admin::tests::read_only_service_account_live -- --ignored --exact
```

The test also accepts the normal `KEYCLOAK_URL` and `KEYCLOAK_CA` variables from
Compose. Stop the local fixture with Ctrl+C in its terminal. See the
[Admin REST API](https://www.keycloak.org/docs-api/latest/rest-api/index.html)
and [server administration guide](https://www.keycloak.org/docs/latest/server_admin/index.html)
for the group-member endpoint and service-account roles.

## NSS module

On GNU/Linux, `make nss-module` builds `target/release/libnss_himmelcloak.so.2`
(or under `CARGO_TARGET_DIR`). The passwd and group lookups by name and ID
currently return `NSS_STATUS_NOTFOUND` with `ENOENT`. HC-52 connects them to
the account snapshot written by `sync-users`.

Run `make nss-smoke` with the pinned Rust toolchain, `strace`, `readelf`, and
glibc's `getent`. The test traces the lookup unit tests for network syscalls,
then runs `getent` in a temporary root with its own `nsswitch.conf`. It needs
permission to create a chroot, either as root in a disposable Linux environment
or through unprivileged user namespaces. Only the temporary root uses the test
configuration. No Keycloak server is needed.

## Disposable Linux test systems

Login changes are only tested in disposable systems, never on a member's own
computer. `make linux-test` builds a Debian 12 container with OpenSSH, the
Himmelcloak PAM module first in the sshd `auth` stack, and a separate local
recovery account. It boots the container, runs the checks below inside it, then
removes it and confirms it is gone. `make linux-shell` boots the same system and
opens a shell in it for manual PAM and SSH testing; it is removed when you exit.
Both work with `CONTAINER=podman`. The system is always Debian 12, so the module
is always built with the default Debian 12 tester image, on the same platform as
the final image; `DISTRO` is refused for these targets.

The PAM and sshd settings follow the charter's example for a disposable test
system (`tests/linux/rootfs/`):

```text
auth     sufficient  pam_himmelcloak.so
auth     required    pam_unix.so try_first_pass
account  required    pam_unix.so
session  required    pam_unix.so
```

```text
UsePAM yes
KbdInteractiveAuthentication yes
PasswordAuthentication no
```

The `account` line for `pam_himmelcloak` is added by HC-42, once the module
returns `PAM_IGNORE` for local-only accounts; until then its account stage
denies everyone.

| Check | Expected |
| --- | --- |
| Synced snapshot fixture (`/var/lib/himmelcloak/users.json`) | present and a valid version-1 sync snapshot |
| `recovery` is in `/etc/passwd` | present |
| Its UID | above 0 and below the snapshot's `uid_min` (200000) |
| Its groups | not the snapshot's GID (200000, `himmelcloak`) |
| Snapshot users, group members, reservations | none name `recovery` or use its UID |
| `pam_himmelcloak.so` | installed and the first `auth` module for sshd |
| Installed module through a private `required` service (`pamtester`) | loads and denies (`Authentication failure`, not `Module is unknown`) |
| SSH keyboard-interactive as `recovery` with its local password | signs in |
| Wrong password, or plain `password` authentication | refused |
| Synced user `alice` (confirmed in the snapshot and not a local account) on the local password path | refused |

The recovery login passing proves the account still works while
`pam_himmelcloak` denies. Because sshd lists the module as `sufficient`, a module
that fails to load would be skipped silently, so the separate `pamtester` check
proves the installed release module really loads. The module needs `libbrotli1`
and `zlib1g` at runtime (libcurl is built with their decoders), so the image
installs them and its build fails with the missing names if any library the
module links against is absent. The recovery password (`local-recovery-test-only`) and the snapshot
fixture exist only inside the image. Containers run on every pull request;
nightly VMs are planned for console login and other cases containers cannot
cover. `tests/ci/test_linux_runner.py` checks the runner itself offline with a
fake container engine: a failing check, an sshd that never starts, or a failed
build still ends with the container removed and the original status returned, and only
the container that run started is ever removed, by the ID the engine returned.
