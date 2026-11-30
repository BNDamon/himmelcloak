## Test login

`himmelcloak-cli test-login` runs a native login through the
authentication engine. It prompts for a username and a hidden password,
then for a device and a hidden one-time code when Keycloak asks for one.
It requires an interactive Unix terminal.

Create or extend `himmelcloak.toml` in the current working directory:

```toml
[login]
server_url = "https://keycloak.test:8443"
realm = "himmelcloak-test"
client_id = "himmelcloak-test-client"
ca_bundle = "/absolute/path/to/tests/keycloak/.generated/ca.pem"
```

Use the server, realm, and public client configured for your deployment.
The server must use HTTPS. Omit `ca_bundle` when the server certificate
is trusted by the system. Never put the user's password in this file.

Run:

```bash
scripts/with-native.sh cargo run --locked -p himmelcloak-cli -- test-login
```

A successful login prints `himmelcloak-cli: login succeeded` and exits
with status 0. Failed logins and configuration errors exit with a
nonzero status and a fixed error message.

The command does not print or persist resulting tokens. Password input
is not echoed. Server-provided failure details are not printed.

`test-login --verbose` (or `HIMMELCLOAK_TRACE=1`) prints a `himmelcloak:`
line to stderr for each step: every HTTPS request with its wolfSSL TLS
version and cipher, the PKCE challenge, the Keycloak page found, the form
field names posted, the code exchange, and the ID-token checks, followed by
the token's issuer, audience, username, and subject once it is verified. On a
failure it adds the libcurl or wolfSSL error, a discovery or JWKS problem, that
Keycloak rejected the answer, or the token check that failed. It never prints passwords, codes, cookie
values, raw tokens, or query strings, and escapes control characters in
text from the server. Names, paths, and verified claims are printed as the
configured Keycloak serves them, so the trace trusts that server.

This command supports username, password, and one-time-code (TOTP and
HOTP) challenges. The code is not echoed. When Keycloak offers several
code devices, the command lists them by number and posts the chosen one;
device labels are printed with control characters removed. Other
challenges, including WebAuthn and required actions, end the login with
an unsupported-challenge message.

When Keycloak offers another method, the command shows a separate visible
choice before asking for a password or code: continue with this method or
try another way. The chooser then lists the offered methods by number and
continues through the selected method's normal prompt. Method labels have
control characters removed. Switching does not restore an already submitted
password or code attempt.

### Validation

Configuration tests cover missing settings, HTTPS enforcement, optional
CA configuration, unrelated configuration tables, and error messages
that do not echo sensitive configuration values.

A live terminal test against the latest Keycloak image must also confirm
successful fixture-user login and that neither the password nor tokens
appear in command output.

## Clear session state

`himmelcloak-cli clear-state` removes one user's existing encrypted
TokenCache entry. It reads `himmelcloak.toml` from the current working
directory.

Add the following settings, using the username and absolute paths for
your existing cache:

```toml
[session]
username = "alice"
cache_directory = "/var/lib/himmelcloak/tokens"
key_file = "/etc/himmelcloak/token.key"
```

The configuration must be a root-owned regular file, must not be a
symlink, and must not be writable by group or others. Its maximum size
is 64 KiB. Running with `sudo` does not change the file's ownership.

On the target Linux system, review the configuration and ensure it is
in a trusted directory before setting its ownership and permissions:

```bash
sudo chown root:root himmelcloak.toml
sudo chmod 0600 himmelcloak.toml
```

Then run the built binary from that directory:

```bash
sudo /absolute/path/to/target/debug/himmelcloak-cli clear-state
```

Build the binary first if needed:

```bash
scripts/with-native.sh cargo build --locked -p himmelcloak-cli
```

The command removes only the configured user's cache entry. It does not
delete the encryption key or other users' entries. Missing cache or key
paths cause an error rather than creating new state.

This clears local cached state; it does not revoke sessions in Keycloak.
The `test-login` command remains stateless: it neither saves nor restores
tokens, and each invocation starts a new authentication flow.

### Clear-state tests

The five library behavioral tests and one CLI integration test require
root-owned fixtures. Plain `cargo test` reports them as ignored instead
of silently passing without exercising the behavior. Parser tests run
without root.

The CLI test verifies that clearing a session removes the selected cache
file, preserves the encryption key and another user's tokens, and
succeeds when repeated.

Run the privileged tests in the tester container:

```bash
make unit-clear-state
```

Expect five passing library tests and one passing CLI integration test.
This target supports Docker and `CONTAINER=podman`, requires no live
Keycloak server, and is included in `make unit`. Core CI also runs these
tests explicitly as root.

Running the ignored tests without root fails with a clear instruction.
Production ownership checks remain unchanged.
