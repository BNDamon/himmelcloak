/*
 * Himmelcloak native Keycloak authentication
 * Copyright (C) 2026 Damon Bun, Joshua Conklin, Kevin Torrecampo,
 * Aidan Garske, Harrison Barrett, and Harman Samra
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
use std::future::Future;
use std::sync::{Arc, RwLock};

use serde_json::Value;

use crate::config::Config;
use crate::error::{Error, Result};
use crate::flow::factor::{Builtin, Factors};
use crate::flow::fetch::Redirect;
use crate::flow::{driver, Answer, AuthFlow, AuthStep, Tokens, DEFAULT_LOGIN_TIMEOUT};
use crate::sensitive_json::SensitiveClaims;
use crate::standard;
use crate::token::{self, Metadata};
use crate::transport::{CurlTransport, HttpTransport};

/// Public Keycloak client. The server requires no himmelcloak extension.
pub struct PublicClientApplication {
    config: Config,
    metadata: Metadata,
    transport: Arc<dyn HttpTransport>,
    jwks: RwLock<Value>,
}

impl PublicClientApplication {
    /// `server_url` is the Keycloak base URL, excluding `/realms/<realm>`.
    pub async fn new(server_url: &str, realm: &str, client_id: &str) -> Result<Self> {
        Self::with_config(Config::new(server_url, realm, client_id)?).await
    }

    pub async fn with_config(config: Config) -> Result<Self> {
        let transport =
            CurlTransport::new(config.ca_bundle.clone(), config.timeout).map_err(setup_failed)?;
        Self::with_transport(config, Arc::new(transport)).await
    }

    pub(crate) async fn with_transport(
        config: Config,
        transport: Arc<dyn HttpTransport>,
    ) -> Result<Self> {
        Self::connect(config, transport).await.map_err(setup_failed)
    }

    async fn connect(config: Config, transport: Arc<dyn HttpTransport>) -> Result<Self> {
        config.validate()?;
        let metadata = token::discover(transport.as_ref(), &config.issuer()?).await?;
        let jwks = token::fetch_jwks(transport.as_ref(), metadata.jwks_uri.clone()).await?;
        Ok(Self {
            config,
            metadata,
            transport,
            jwks: RwLock::new(jwks),
        })
    }

    /// Direct Access Grant fast path. Returns an error if this Keycloak client disables it.
    pub async fn acquire_token_by_password(
        &self,
        username: &str,
        password: &str,
        totp: Option<&str>,
    ) -> Result<Tokens> {
        if !cfg!(feature = "password") {
            return Err(Error::UnsupportedFactor);
        }
        if totp.is_some() && !cfg!(feature = "totp") {
            return Err(Error::UnsupportedFactor);
        }
        let mut fields = vec![
            ("grant_type", "password"),
            ("client_id", self.config.client_id.as_str()),
            ("scope", "openid"),
            ("username", username),
            ("password", password),
        ];
        if let Some(code) = totp {
            fields.push(("totp", code));
        }
        let mut tokens = standard::acquire(
            self.transport.as_ref(),
            self.metadata.token_endpoint.clone(),
            &fields,
            true,
        )
        .await?;
        let claims = self.verify_tokens(&tokens, None).await?;
        tokens.verified_subject = claims.get("sub").and_then(Value::as_str).map(str::to_owned);
        tokens.verified_issuer = Some(self.metadata.issuer.clone());
        tokens.verified_client_id = Some(self.config.client_id.clone());
        tokens.verified_refresh_token = tokens.refresh_token.clone();
        Ok(tokens)
    }

    /// Refresh a verified session, retaining its subject when Keycloak omits a new ID token.
    pub async fn refresh_tokens(&self, previous: &Tokens) -> Result<Tokens> {
        let subject = self.session_subject(previous)?;
        let refresh_token = previous
            .refresh_token
            .as_deref()
            .ok_or(Error::Protocol("session has no refresh token"))?;
        if previous.verified_refresh_token.as_deref() != Some(refresh_token) {
            return Err(Error::TokenValidation("refresh token changed"));
        }
        let mut tokens = standard::acquire(
            self.transport.as_ref(),
            self.metadata.token_endpoint.clone(),
            &[
                ("grant_type", "refresh_token"),
                ("client_id", self.config.client_id.as_str()),
                ("refresh_token", refresh_token),
            ],
            false,
        )
        .await?;
        if tokens.id_token.is_some() {
            let claims = self.verify_tokens(&tokens, None).await?;
            if claims.get("sub").and_then(Value::as_str) != Some(subject) {
                return Err(Error::TokenValidation("refreshed subject mismatch"));
            }
        } else {
            let user = standard::userinfo(
                self.transport.as_ref(),
                self.metadata.userinfo_endpoint.clone(),
                &tokens.access_token,
            )
            .await?;
            if user.get("sub").and_then(Value::as_str) != Some(subject) {
                return Err(Error::TokenValidation("refreshed subject mismatch"));
            }
        }
        if tokens.refresh_token.is_none() {
            tokens.refresh_token = Some(refresh_token.to_owned());
        }
        tokens.verified_subject = Some(subject.to_owned());
        tokens.verified_issuer = Some(self.metadata.issuer.clone());
        tokens.verified_client_id = Some(self.config.client_id.clone());
        tokens.verified_refresh_token = tokens.refresh_token.clone();
        Ok(tokens)
    }

    pub async fn revoke_token(&self, token: &str) -> Result<()> {
        standard::revoke(
            self.transport.as_ref(),
            self.metadata.revocation_endpoint.clone(),
            &self.config.client_id,
            token,
        )
        .await
    }

    /// Fetch user information and require it to match the verified session subject.
    pub async fn userinfo(&self, tokens: &Tokens) -> Result<Value> {
        let subject = self.session_subject(tokens)?;
        if tokens.id_token.is_some() {
            let claims = self.verify_tokens(tokens, None).await?;
            if claims.get("sub").and_then(Value::as_str) != Some(subject) {
                return Err(Error::TokenValidation("session subject mismatch"));
            }
        }
        let user = standard::userinfo(
            self.transport.as_ref(),
            self.metadata.userinfo_endpoint.clone(),
            &tokens.access_token,
        )
        .await?;
        if user.get("sub").and_then(Value::as_str) != Some(subject) {
            return Err(Error::TokenValidation("userinfo subject mismatch"));
        }
        Ok(user.into_value())
    }

    fn session_subject<'a>(&self, tokens: &'a Tokens) -> Result<&'a str> {
        let subject = tokens
            .verified_subject
            .as_deref()
            .ok_or(Error::TokenValidation("unverified session"))?;
        if tokens.verified_issuer.as_deref() != Some(&self.metadata.issuer)
            || tokens.verified_client_id.as_deref() != Some(&self.config.client_id)
        {
            return Err(Error::TokenValidation("session issuer or client mismatch"));
        }
        Ok(subject)
    }

    pub(crate) async fn verify_tokens(
        &self,
        tokens: &Tokens,
        nonce: Option<&str>,
    ) -> Result<SensitiveClaims> {
        let id_token = tokens
            .id_token
            .as_deref()
            .ok_or(Error::TokenValidation("missing ID token"))?;
        let (kid, algorithm) = token::token_key_info(id_token)?;
        let known = self
            .jwks
            .read()
            .map_err(|_| Error::Protocol("JWKS lock poisoned"))
            .map(|jwks| token::jwks_has_eligible_key(&jwks, &kid, &algorithm))?;
        if !known {
            let fetched =
                token::fetch_jwks(self.transport.as_ref(), self.metadata.jwks_uri.clone()).await?;
            *self
                .jwks
                .write()
                .map_err(|_| Error::Protocol("JWKS lock poisoned"))? = fetched;
        }
        let jwks = self
            .jwks
            .read()
            .map_err(|_| Error::Protocol("JWKS lock poisoned"))?;
        token::verify_id_token(
            id_token,
            &jwks,
            &self.metadata.issuer,
            &self.config.client_id,
            nonce,
        )
    }

    pub(crate) fn authorization_url(&self, start: &Start, flow: &mut AuthFlow) -> Result<url::Url> {
        flow.ensure_active()?;
        crate::trace::step("login start: pkce, state, nonce from wolfCrypt RNG");
        token::authorization_url(
            &self.metadata.authorization_endpoint,
            token::AuthorizationParameters {
                client_id: &self.config.client_id,
                redirect_uri: &self.config.redirect_uri,
                login_hint: start.login_hint.as_deref(),
                scopes: &start.scopes,
                pkce_verifier: flow.pkce_verifier(),
                state: flow.oauth_state(),
                nonce: flow.nonce(),
            },
        )
    }

    /// Exchange the callback's code for tokens that pass the ID token checks, ending the login.
    /// A failed or abandoned exchange also ends it: the code is single-use.
    pub(crate) fn exchange_code<'a>(
        &'a self,
        callback: driver::Callback,
        flow: &'a mut AuthFlow,
    ) -> impl Future<Output = Result<Tokens>> + 'a {
        // Not an async fn: the guard must exist before the first poll, or an unpolled drop leaks it.
        let login = EndLogin(flow);
        async move {
            login.0.ensure_active()?;
            let tokens = self
                .redeem_code(&callback.code, login.0.pkce_verifier(), login.0.nonce())
                .await?;
            login.0.finish()?;
            Ok(tokens)
        }
    }

    /// Complete the login when `redirect` is Keycloak's redirect to the registered callback.
    /// Any other redirect returns `Ok(None)` and leaves the login running. A refused callback
    /// ends the login, so it cannot be retried with another code.
    pub(crate) async fn complete_at_callback(
        &self,
        redirect: &Redirect,
        flow: &mut AuthFlow,
    ) -> Result<Option<AuthStep>> {
        // An ended login follows no redirect at all, not only the callback.
        flow.ensure_active()?;
        let callback = match driver::callback(redirect, &self.config.redirect_uri, flow) {
            Ok(Some(callback)) => {
                crate::trace::step("callback: redirect to redirect_uri, state ok, code received");
                callback
            }
            Ok(None) => return Ok(None),
            Err(error) => {
                flow.fail();
                return Err(error);
            }
        };
        let tokens = self.exchange_code(callback, flow).await?;
        Ok(Some(AuthStep::Complete(tokens)))
    }

    /// Authorization-code grant for a public client (RFC 6749 section 4.1.3, RFC 7636 section 4.5).
    async fn redeem_code(&self, code: &str, verifier: &str, nonce: &str) -> Result<Tokens> {
        crate::trace::step("token exchange: grant_type=authorization_code with pkce verifier");
        let mut tokens = standard::acquire(
            self.transport.as_ref(),
            self.metadata.token_endpoint.clone(),
            &[
                ("grant_type", "authorization_code"),
                ("client_id", self.config.client_id.as_str()),
                ("code", code),
                ("redirect_uri", self.config.redirect_uri.as_str()),
                ("code_verifier", verifier),
            ],
            true,
        )
        .await?;
        let claims = self.verify_tokens(&tokens, Some(nonce)).await?;
        tokens.verified_subject = claims.get("sub").and_then(Value::as_str).map(str::to_owned);
        tokens.verified_issuer = Some(self.metadata.issuer.clone());
        tokens.verified_client_id = Some(self.config.client_id.clone());
        tokens.verified_refresh_token = tokens.refresh_token.clone();
        Ok(tokens)
    }

    /// Start a native login and return the flow with its first step.
    pub async fn initiate_auth_flow(&self, start: Start) -> Result<(AuthFlow, AuthStep)> {
        self.initiate_with(&Builtin, &start).await
    }

    pub(crate) async fn initiate_with(
        &self,
        factors: &dyn Factors,
        start: &Start,
    ) -> Result<(AuthFlow, AuthStep)> {
        let mut flow = AuthFlow::new(DEFAULT_LOGIN_TIMEOUT)?;
        let step = driver::begin(self, factors, start, &mut flow).await?;
        Ok((flow, step))
    }

    /// Answer the waiting challenge. Any error ends the login.
    pub async fn continue_auth_flow(
        &self,
        flow: &mut AuthFlow,
        answer: Answer,
    ) -> Result<AuthStep> {
        driver::advance(self, &Builtin, flow, answer).await
    }

    pub(crate) fn transport(&self) -> &dyn HttpTransport {
        self.transport.as_ref()
    }

    /// Who a login belongs to: the realm, client, and callback its authorization request named.
    pub(crate) fn login_client(&self) -> String {
        format!(
            "{} {} {}",
            self.metadata.issuer, self.config.client_id, self.config.redirect_uri
        )
    }
}

/// Options for a native browser-flow login.
#[derive(Default)]
pub struct Start {
    pub login_hint: Option<String>,
    pub scopes: Vec<String>,
}

/// Fails the login when dropped unfinished, including when the caller drops an exchange
/// mid-request: whether Keycloak redeemed the code is then unknown.
struct EndLogin<'a>(&'a mut AuthFlow);

impl Drop for EndLogin<'_> {
    fn drop(&mut self) {
        // A finished login stays finished: fail only changes an active flow.
        self.0.fail();
    }
}

fn setup_failed(error: Error) -> Error {
    crate::trace::step(format_args!("client setup failed: error={error}"));
    error
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, VecDeque};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex, RwLock};
    use std::time::Duration;

    use serde_json::{json, Value};
    use url::{form_urlencoded, Url};
    use zeroize::Zeroizing;

    use super::{PublicClientApplication, Start};
    use crate::config::Config;
    use crate::error::{Error, Result};
    use crate::flow::classify::PageKind;
    use crate::flow::driver::{self, Callback};
    use crate::flow::factor::{Builtin, Factors, PageFactor};
    use crate::flow::fetch::{Redirect, RedirectKind};
    use crate::flow::Tokens;
    use crate::flow::{Answer, AuthFlow, AuthStep, Challenge, OtpDevice, DEFAULT_LOGIN_TIMEOUT};
    use crate::token::Metadata;
    use crate::transport::{HttpTransport, Method, Request, Response};

    struct RecordedTransport(Mutex<VecDeque<Response>>);

    impl HttpTransport for RecordedTransport {
        fn send(
            &self,
            _request: Request,
        ) -> Pin<Box<dyn Future<Output = Result<Response>> + Send + '_>> {
            let response = self.0.lock().unwrap().pop_front().unwrap();
            Box::pin(async move { Ok(response) })
        }
    }

    fn response(body: Value) -> Response {
        Response {
            status: 200,
            headers: Vec::new(),
            body: serde_json::to_vec(&body).unwrap(),
            cookies: Vec::new(),
        }
    }

    fn app(jwks: Value, responses: Vec<Response>) -> PublicClientApplication {
        app_with(
            jwks,
            Arc::new(RecordedTransport(Mutex::new(responses.into()))),
        )
    }

    fn app_with(jwks: Value, transport: Arc<dyn HttpTransport>) -> PublicClientApplication {
        let config = Config::new("https://example.test", "test", "client").unwrap();
        let url = |path: &str| Url::parse(&format!("https://example.test/{path}")).unwrap();
        PublicClientApplication {
            config,
            metadata: Metadata {
                issuer: "https://example.test/realms/test".to_owned(),
                authorization_endpoint: url("auth"),
                token_endpoint: url("token"),
                jwks_uri: url("jwks"),
                userinfo_endpoint: url("userinfo"),
                revocation_endpoint: url("revoke"),
            },
            transport,
            jwks: RwLock::new(jwks),
        }
    }

    #[test]
    fn client_setup_failures_reach_the_trace() {
        let config = || Config::new("https://example.test", "test", "client").unwrap();
        let discovery = |issuer: &str| {
            response(json!({
                "issuer": issuer,
                "authorization_endpoint": "https://example.test/realms/test/auth",
                "token_endpoint": "https://example.test/realms/test/token",
                "jwks_uri": "https://example.test/realms/test/certs",
                "userinfo_endpoint": "https://example.test/realms/test/userinfo",
                "revocation_endpoint": "https://example.test/realms/test/revoke"
            }))
        };
        let connect = |responses: Vec<Response>| {
            PublicClientApplication::with_transport(
                config(),
                Arc::new(RecordedTransport(Mutex::new(responses.into()))),
            )
        };
        let _verbose = crate::trace::VERBOSE_TEST
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        crate::trace::set_verbose(true);
        let mismatch = runtime.block_on(connect(vec![discovery("https://other.test/realms/test")]));
        let no_keys = runtime.block_on(connect(vec![
            discovery("https://example.test/realms/test"),
            response(json!({"keys": []})),
        ]));
        crate::trace::set_verbose(false);

        assert!(matches!(
            mismatch,
            Err(Error::Protocol("discovered issuer mismatch"))
        ));
        assert!(matches!(no_keys, Err(Error::Protocol("JWKS has no keys"))));
        let captured = crate::trace::CAPTURED.lock().unwrap().clone();
        for reason in ["discovered issuer mismatch", "JWKS has no keys"] {
            let line =
                format!("himmelcloak: client setup failed: error=OIDC protocol error: {reason}");
            assert!(
                captured.iter().any(|traced| traced.contains(&line)),
                "no {line:?} in {captured:?}"
            );
        }
    }

    /// Answers from a script and records each request's URL and form body.
    struct TokenEndpoint {
        replies: Mutex<VecDeque<Result<Response>>>,
        sent: Mutex<Vec<(String, String)>>,
    }

    impl HttpTransport for TokenEndpoint {
        fn send(
            &self,
            request: Request,
        ) -> Pin<Box<dyn Future<Output = Result<Response>> + Send + '_>> {
            let body = String::from_utf8(request.body.clone()).unwrap();
            self.sent
                .lock()
                .unwrap()
                .push((request.url.to_string(), body));
            let reply = self.replies.lock().unwrap().pop_front().unwrap();
            Box::pin(async move { reply })
        }
    }

    /// Never answers, like a token endpoint that hangs.
    struct Stalled;

    impl HttpTransport for Stalled {
        fn send(
            &self,
            _request: Request,
        ) -> Pin<Box<dyn Future<Output = Result<Response>> + Send + '_>> {
            Box::pin(std::future::pending())
        }
    }

    fn token_app(
        jwks: Value,
        replies: Vec<Result<Response>>,
    ) -> (PublicClientApplication, Arc<TokenEndpoint>) {
        let endpoint = Arc::new(TokenEndpoint {
            replies: Mutex::new(replies.into()),
            sent: Mutex::new(Vec::new()),
        });
        (app_with(jwks, endpoint.clone()), endpoint)
    }

    fn reply(status: u32, body: &str) -> Result<Response> {
        Ok(Response {
            status,
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
            cookies: Vec::new(),
        })
    }

    const FIXTURE_NONCE: &str = "fixture-login-nonce-01";

    fn nonce_fixture() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/rs256_id_token_nonce.json")).unwrap()
    }

    fn token_response(id_token: &Value) -> String {
        json!({
            "access_token": "access",
            "refresh_token": "refresh",
            "id_token": id_token,
            "token_type": "Bearer"
        })
        .to_string()
    }

    fn callback() -> Callback {
        Callback {
            code: "synthetic-code".to_owned(),
        }
    }

    fn sent_fields(endpoint: &TokenEndpoint) -> Vec<(String, String)> {
        let sent = endpoint.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, "https://example.test/token");
        form_urlencoded::parse(sent[0].1.as_bytes())
            .into_owned()
            .collect()
    }

    #[tokio::test]
    async fn code_exchange_posts_the_pkce_grant_and_binds_the_session() {
        let fixture = nonce_fixture();
        let (client, endpoint) = token_app(
            fixture["jwk"].clone(),
            vec![reply(200, &token_response(&fixture["token"]))],
        );
        let tokens = client
            .redeem_code("synthetic-code", "synthetic-verifier", FIXTURE_NONCE)
            .await
            .unwrap();
        assert_eq!(tokens.access_token, "access");
        assert_eq!(tokens.verified_subject.as_deref(), Some("alice"));
        assert_eq!(
            tokens.verified_issuer.as_deref(),
            Some("https://example.test/realms/test")
        );
        assert_eq!(tokens.verified_client_id.as_deref(), Some("client"));
        assert_eq!(tokens.verified_refresh_token.as_deref(), Some("refresh"));
        let expected = [
            ("grant_type", "authorization_code"),
            ("client_id", "client"),
            ("code", "synthetic-code"),
            ("redirect_uri", "http://127.0.0.1:8845/himmelcloak/callback"),
            ("code_verifier", "synthetic-verifier"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()));
        assert_eq!(sent_fields(&endpoint), expected);
    }

    #[tokio::test]
    async fn code_exchange_maps_token_endpoint_rejections() {
        let grant_setting =
            Error::InvalidConfiguration("Keycloak rejected the client or requested grant");
        let cases = [
            (
                reply(
                    400,
                    r#"{"error":"invalid_grant","error_description":"Code not valid"}"#,
                ),
                Error::AuthenticationRejected,
            ),
            (
                reply(
                    400,
                    r#"{"error":"invalid_grant","error_description":"Code is expired"}"#,
                ),
                Error::AuthenticationRejected,
            ),
            (
                reply(400, r#"{"error":"invalid_client"}"#),
                grant_setting.clone(),
            ),
            (
                reply(400, r#"{"error":"unauthorized_client"}"#),
                grant_setting.clone(),
            ),
            (
                reply(400, r#"{"error":"unsupported_grant_type"}"#),
                grant_setting.clone(),
            ),
            (reply(400, r#"{"error":"invalid_request"}"#), grant_setting),
            (
                reply(400, r#"{"error":"server_error"}"#),
                Error::HttpStatus(400),
            ),
            (reply(401, "{}"), Error::AuthenticationRejected),
            (reply(500, ""), Error::HttpStatus(500)),
            (
                Err(Error::Transport("connection reset".to_owned())),
                Error::Transport("connection reset".to_owned()),
            ),
        ];
        for (answer, expected) in cases {
            let (client, _) = token_app(json!({}), vec![answer]);
            let want = Some(expected);
            assert_eq!(
                client
                    .redeem_code("wrong-code", "verifier", FIXTURE_NONCE)
                    .await
                    .err(),
                want,
                "{want:?}"
            );
        }
    }

    #[tokio::test]
    async fn code_exchange_rejects_malformed_token_responses() {
        let fixture = nonce_fixture();
        let id_token = fixture["token"].as_str().unwrap();
        let invalid = Error::Protocol("invalid token response");
        let wrong_type = Error::Protocol("unexpected token type");
        let cases = [
            ("not json".to_owned(), invalid.clone()),
            (
                json!({"token_type":"Bearer","id_token":id_token}).to_string(),
                invalid.clone(),
            ),
            (
                json!({"access_token":"access","id_token":id_token}).to_string(),
                invalid.clone(),
            ),
            (
                json!({"access_token":"access","token_type":"Bearer","id_token":7}).to_string(),
                invalid,
            ),
            (
                json!({"access_token":"access","token_type":"MAC","id_token":id_token}).to_string(),
                wrong_type.clone(),
            ),
            (
                json!({"access_token":"","token_type":"Bearer","id_token":id_token}).to_string(),
                wrong_type,
            ),
            (
                json!({"access_token":"access","token_type":"Bearer"}).to_string(),
                Error::Protocol("token response has no ID token"),
            ),
        ];
        for (body, expected) in cases {
            let (client, _) = token_app(fixture["jwk"].clone(), vec![reply(200, &body)]);
            assert_eq!(
                client
                    .redeem_code("code", "verifier", FIXTURE_NONCE)
                    .await
                    .err(),
                Some(expected),
                "{body}"
            );
        }
    }

    #[tokio::test]
    async fn code_exchange_requires_the_nonce_this_login_sent() {
        let bound = nonce_fixture();
        let unbound: Value =
            serde_json::from_str(include_str!("../tests/fixtures/rs256_id_token.json")).unwrap();
        for (fixture, nonce) in [(&bound, "another-login-nonce"), (&unbound, FIXTURE_NONCE)] {
            let (client, _) = token_app(
                fixture["jwk"].clone(),
                vec![reply(200, &token_response(&fixture["token"]))],
            );
            assert_eq!(
                client.redeem_code("code", "verifier", nonce).await.err(),
                Some(Error::TokenValidation("nonce mismatch"))
            );
        }
    }

    #[tokio::test]
    async fn code_exchange_applies_the_id_token_checks() {
        let fixture = nonce_fixture();
        let (mut other_client, _) = token_app(
            fixture["jwk"].clone(),
            vec![reply(200, &token_response(&fixture["token"]))],
        );
        other_client.config.client_id = "another-client".to_owned();
        assert_eq!(
            other_client
                .redeem_code("code", "verifier", FIXTURE_NONCE)
                .await
                .err(),
            Some(Error::TokenValidation("audience mismatch"))
        );

        let mut tampered = fixture["token"].as_str().unwrap().as_bytes().to_vec();
        let signature_start = tampered.iter().rposition(|byte| *byte == b'.').unwrap() + 1;
        tampered[signature_start] = b"BA"[usize::from(tampered[signature_start] != b'A')];
        let tampered = String::from_utf8(tampered).unwrap();
        let (client, _) = token_app(
            fixture["jwk"].clone(),
            vec![reply(200, &token_response(&json!(tampered)))],
        );
        assert_eq!(
            client
                .redeem_code("code", "verifier", FIXTURE_NONCE)
                .await
                .err(),
            Some(Error::TokenValidation("invalid signature"))
        );
    }

    #[tokio::test]
    async fn code_exchange_sends_nothing_for_an_ended_login() {
        let mut cancelled = AuthFlow::new(DEFAULT_LOGIN_TIMEOUT).unwrap();
        cancelled.cancel();
        let mut expired = AuthFlow::new(Duration::ZERO).unwrap();
        let mut finished = AuthFlow::new(DEFAULT_LOGIN_TIMEOUT).unwrap();
        finished.finish().unwrap();
        for (flow, expected) in [
            (&mut cancelled, Error::Cancelled),
            (&mut expired, Error::Expired),
            (
                &mut finished,
                Error::Protocol("login flow already finished"),
            ),
        ] {
            let (client, endpoint) = token_app(json!({}), vec![]);
            assert_eq!(
                client.exchange_code(callback(), flow).await.err(),
                Some(expected)
            );
            assert!(endpoint.sent.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn code_exchange_finishes_the_login_with_verified_tokens() {
        let fixture = nonce_fixture();
        let (client, endpoint) = token_app(
            fixture["jwk"].clone(),
            vec![reply(200, &token_response(&fixture["token"]))],
        );
        let mut flow = AuthFlow::with_nonce(DEFAULT_LOGIN_TIMEOUT, FIXTURE_NONCE).unwrap();
        let verifier = flow.pkce_verifier().to_owned();
        let tokens = client.exchange_code(callback(), &mut flow).await.unwrap();
        assert_eq!(tokens.verified_subject.as_deref(), Some("alice"));
        let fields: HashMap<_, _> = sent_fields(&endpoint).into_iter().collect();
        assert_eq!(fields["code_verifier"], verifier);
        assert_eq!(
            flow.ensure_active().err(),
            Some(Error::Protocol("login flow already finished"))
        );
        assert!(flow.pkce_verifier().is_empty() && flow.nonce().is_empty());
    }

    #[tokio::test]
    async fn an_abandoned_code_exchange_ends_the_login() {
        let client = app_with(json!({}), Arc::new(Stalled));
        let mut never_polled = AuthFlow::new(DEFAULT_LOGIN_TIMEOUT).unwrap();
        drop(client.exchange_code(callback(), &mut never_polled));
        let mut timed_out = AuthFlow::new(DEFAULT_LOGIN_TIMEOUT).unwrap();
        let exchange = client.exchange_code(callback(), &mut timed_out);
        assert!(tokio::time::timeout(Duration::from_millis(10), exchange)
            .await
            .is_err());
        for flow in [&mut never_polled, &mut timed_out] {
            assert_eq!(
                flow.ensure_active().err(),
                Some(Error::Protocol("login flow failed"))
            );
            assert!(flow.pkce_verifier().is_empty() && flow.nonce().is_empty());
        }
    }

    #[tokio::test]
    async fn code_exchange_sends_the_login_verifier_and_ends_a_failed_login() {
        let fixture = nonce_fixture();
        let cases = [
            (
                reply(400, r#"{"error":"invalid_grant"}"#),
                Error::AuthenticationRejected,
            ),
            // Signed and nonce-bound, but not to this login's random nonce.
            (
                reply(200, &token_response(&fixture["token"])),
                Error::TokenValidation("nonce mismatch"),
            ),
        ];
        for (answer, expected) in cases {
            let (client, endpoint) = token_app(fixture["jwk"].clone(), vec![answer]);
            let mut flow = AuthFlow::new(DEFAULT_LOGIN_TIMEOUT).unwrap();
            let verifier = flow.pkce_verifier().to_owned();
            assert_eq!(
                client.exchange_code(callback(), &mut flow).await.err(),
                Some(expected)
            );
            let fields: HashMap<_, _> = sent_fields(&endpoint).into_iter().collect();
            assert_eq!(fields["code"], "synthetic-code");
            assert_eq!(fields["code_verifier"], verifier);
            assert_eq!(
                flow.ensure_active().err(),
                Some(Error::Protocol("login flow failed"))
            );
            assert!(flow.pkce_verifier().is_empty() && flow.nonce().is_empty());
        }
    }

    const CALLBACK: &str = "http://127.0.0.1:8845/himmelcloak/callback";

    fn redirect_to(location: &str) -> Redirect {
        Redirect {
            location: Url::parse(location).unwrap(),
            same_origin: false,
            kind: RedirectKind::Found,
        }
    }

    #[tokio::test]
    async fn the_callback_completes_the_login_once() {
        let fixture = nonce_fixture();
        let (client, endpoint) = token_app(
            fixture["jwk"].clone(),
            vec![reply(200, &token_response(&fixture["token"]))],
        );
        let mut flow = AuthFlow::with_nonce(DEFAULT_LOGIN_TIMEOUT, FIXTURE_NONCE).unwrap();
        let redirect = redirect_to(&format!(
            "{CALLBACK}?code=synthetic-code&state={}",
            flow.oauth_state()
        ));
        let Some(AuthStep::Complete(tokens)) = client
            .complete_at_callback(&redirect, &mut flow)
            .await
            .unwrap()
        else {
            panic!("the callback must complete the login");
        };
        assert_eq!(tokens.verified_subject.as_deref(), Some("alice"));
        let fields: HashMap<_, _> = sent_fields(&endpoint).into_iter().collect();
        assert_eq!(fields["code"], "synthetic-code");

        // A replayed callback redeems nothing: the login it belonged to is over.
        assert_eq!(
            client
                .complete_at_callback(&redirect, &mut flow)
                .await
                .err(),
            Some(Error::Protocol("login flow already finished"))
        );
        assert_eq!(endpoint.sent.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn other_redirects_leave_an_active_login_running() {
        let (client, endpoint) = token_app(json!({}), vec![]);
        let mut flow = AuthFlow::new(DEFAULT_LOGIN_TIMEOUT).unwrap();
        let redirect =
            redirect_to("https://example.test/realms/test/login-actions/required-action");
        assert!(client
            .complete_at_callback(&redirect, &mut flow)
            .await
            .unwrap()
            .is_none());
        assert!(flow.is_active());

        let mut cancelled = AuthFlow::new(DEFAULT_LOGIN_TIMEOUT).unwrap();
        cancelled.cancel();
        let mut expired = AuthFlow::new(Duration::ZERO).unwrap();
        for (ended, expected) in [
            (&mut cancelled, Error::Cancelled),
            (&mut expired, Error::Expired),
        ] {
            assert_eq!(
                client.complete_at_callback(&redirect, ended).await.err(),
                Some(expected)
            );
        }
        assert!(endpoint.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_refused_callback_ends_the_login_without_redeeming() {
        let cases = [
            (
                "code=c&state=another-login",
                Error::Protocol("callback state mismatch"),
            ),
            (
                "error=access_denied&state={state}",
                Error::AuthenticationRejected,
            ),
            ("state={state}", Error::Protocol("callback without code")),
        ];
        for (query, expected) in cases {
            let (client, endpoint) = token_app(json!({}), vec![]);
            let mut flow = AuthFlow::new(DEFAULT_LOGIN_TIMEOUT).unwrap();
            let query = query.replace("{state}", flow.oauth_state());
            let redirect = redirect_to(&format!("{CALLBACK}?{query}"));
            assert_eq!(
                client
                    .complete_at_callback(&redirect, &mut flow)
                    .await
                    .err(),
                Some(expected),
                "{query}"
            );
            assert_eq!(
                flow.ensure_active().err(),
                Some(Error::Protocol("login flow failed"))
            );
            assert!(flow.pkce_verifier().is_empty() && flow.nonce().is_empty());
            assert!(endpoint.sent.lock().unwrap().is_empty());
        }

        // A code that arrives after the login ran out of time is never redeemed.
        let (client, endpoint) = token_app(json!({}), vec![]);
        let mut expired = AuthFlow::new(Duration::ZERO).unwrap();
        let redirect = redirect_to(&format!(
            "{CALLBACK}?code=c&state={}",
            expired.oauth_state()
        ));
        assert_eq!(
            client
                .complete_at_callback(&redirect, &mut expired)
                .await
                .err(),
            Some(Error::Expired)
        );
        assert!(endpoint.sent.lock().unwrap().is_empty());
    }

    #[test]
    fn authorization_request_uses_the_flow_secrets() {
        let client = app(json!({}), vec![]);
        let mut flow = AuthFlow::new(DEFAULT_LOGIN_TIMEOUT).unwrap();
        let start = Start {
            login_hint: Some("alice@example.test".to_owned()),
            scopes: vec!["profile".to_owned()],
        };
        let url = client.authorization_url(&start, &mut flow).unwrap();
        let parameters: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(parameters.get("state").unwrap(), flow.oauth_state());
        assert_eq!(parameters.get("nonce").unwrap(), flow.nonce());
        assert_eq!(parameters.get("code_challenge_method").unwrap(), "S256");
        assert_eq!(parameters.get("scope").unwrap(), "openid profile");
        assert_eq!(parameters.get("login_hint").unwrap(), "alice@example.test");

        let mut ended = flow;
        ended.cancel();
        assert!(client.authorization_url(&start, &mut ended).is_err());

        let mut expired = AuthFlow::new(Duration::ZERO).unwrap();
        assert_eq!(
            client.authorization_url(&start, &mut expired).err(),
            Some(Error::Expired)
        );
    }

    #[cfg(feature = "password")]
    #[tokio::test]
    async fn refresh_without_id_token_preserves_verified_userinfo_subject() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/rs256_id_token.json")).unwrap();
        let client = app(
            fixture["jwk"].clone(),
            vec![
                response(json!({
                    "access_token": "original-access",
                    "refresh_token": "original-refresh",
                    "id_token": fixture["token"],
                    "token_type": "Bearer"
                })),
                response(json!({"access_token":"new-access","token_type":"Bearer"})),
                response(json!({"sub":"alice"})),
                response(json!({"sub":"alice"})),
                response(json!({"sub":"mallory","private":{"name":"hidden"}})),
            ],
        );
        let original = client
            .acquire_token_by_password("alice", "test-password", None)
            .await
            .unwrap();
        let refreshed = client.refresh_tokens(&original).await.unwrap();
        assert_eq!(refreshed.access_token, "new-access");
        assert_eq!(refreshed.refresh_token.as_deref(), Some("original-refresh"));
        assert!(refreshed.id_token.is_none());
        assert_eq!(client.userinfo(&refreshed).await.unwrap()["sub"], "alice");
        assert_eq!(
            client.userinfo(&refreshed).await.err(),
            Some(Error::TokenValidation("userinfo subject mismatch"))
        );
    }

    #[tokio::test]
    async fn refresh_rejects_a_signed_id_token_for_another_subject() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/rs256_id_token.json")).unwrap();
        let client = app(
            fixture["jwk"].clone(),
            vec![response(json!({
                "access_token": "new-access",
                "id_token": fixture["token"],
                "token_type": "Bearer"
            }))],
        );
        let previous = Tokens {
            access_token: "previous-access".to_owned(),
            refresh_token: Some("previous-refresh".to_owned()),
            id_token: None,
            verified_subject: Some("mallory".to_owned()),
            verified_issuer: Some("https://example.test/realms/test".to_owned()),
            verified_client_id: Some("client".to_owned()),
            verified_refresh_token: Some("previous-refresh".to_owned()),
        };
        assert_eq!(
            client.refresh_tokens(&previous).await.err(),
            Some(Error::TokenValidation("refreshed subject mismatch"))
        );
    }

    #[tokio::test]
    async fn refresh_rejects_an_access_token_for_another_subject_without_an_id_token() {
        let client = app(
            json!({}),
            vec![
                response(json!({"access_token":"other-access","token_type":"Bearer"})),
                response(json!({"sub":"mallory"})),
            ],
        );
        let previous = Tokens {
            access_token: "alice-access".to_owned(),
            refresh_token: Some("alice-refresh".to_owned()),
            id_token: None,
            verified_subject: Some("alice".to_owned()),
            verified_issuer: Some("https://example.test/realms/test".to_owned()),
            verified_client_id: Some("client".to_owned()),
            verified_refresh_token: Some("alice-refresh".to_owned()),
        };
        assert_eq!(
            client.refresh_tokens(&previous).await.err(),
            Some(Error::TokenValidation("refreshed subject mismatch"))
        );
    }

    #[tokio::test]
    async fn refresh_rejects_a_swapped_refresh_token_without_an_id_token() {
        let client = app(serde_json::json!({}), vec![]);
        let previous = Tokens {
            access_token: "alice-access".to_owned(),
            refresh_token: Some("bob-refresh".to_owned()),
            id_token: None,
            verified_subject: Some("alice".to_owned()),
            verified_issuer: Some("https://example.test/realms/test".to_owned()),
            verified_client_id: Some("client".to_owned()),
            verified_refresh_token: Some("alice-refresh".to_owned()),
        };
        assert_eq!(
            client.refresh_tokens(&previous).await.err(),
            Some(Error::TokenValidation("refresh token changed"))
        );
    }

    #[tokio::test]
    async fn sessions_never_send_tokens_to_another_issuer_or_client() {
        let tokens = Tokens {
            access_token: "alice-access".to_owned(),
            refresh_token: Some("alice-refresh".to_owned()),
            id_token: None,
            verified_subject: Some("alice".to_owned()),
            verified_issuer: Some("https://example.test/realms/test".to_owned()),
            verified_client_id: Some("client".to_owned()),
            verified_refresh_token: Some("alice-refresh".to_owned()),
        };
        let mut wrong_client = app(json!({}), vec![]);
        wrong_client.config.client_id = "another-client".to_owned();
        let mut wrong_issuer = app(json!({}), vec![]);
        wrong_issuer.metadata.issuer = "https://other.test/realms/test".to_owned();
        for client in [&wrong_client, &wrong_issuer] {
            assert_eq!(
                client.refresh_tokens(&tokens).await.err(),
                Some(Error::TokenValidation("session issuer or client mismatch"))
            );
            assert_eq!(
                client.userinfo(&tokens).await.err(),
                Some(Error::TokenValidation("session issuer or client mismatch"))
            );
        }
    }

    #[tokio::test]
    async fn refresh_keeps_a_rotated_token_available_for_the_next_refresh() {
        let client = app(
            serde_json::json!({}),
            vec![
                response(json!({
                    "access_token": "first-access",
                    "refresh_token": "first-refresh",
                    "token_type": "Bearer"
                })),
                response(json!({"sub":"alice"})),
                response(json!({
                    "access_token": "second-access",
                    "refresh_token": "second-refresh",
                    "token_type": "Bearer"
                })),
                response(json!({"sub":"alice"})),
            ],
        );
        let previous = Tokens {
            access_token: "original-access".to_owned(),
            refresh_token: Some("original-refresh".to_owned()),
            id_token: None,
            verified_subject: Some("alice".to_owned()),
            verified_issuer: Some("https://example.test/realms/test".to_owned()),
            verified_client_id: Some("client".to_owned()),
            verified_refresh_token: Some("original-refresh".to_owned()),
        };
        let first = client.refresh_tokens(&previous).await.unwrap();
        assert_eq!(first.refresh_token.as_deref(), Some("first-refresh"));
        let second = client.refresh_tokens(&first).await.unwrap();
        assert_eq!(second.refresh_token.as_deref(), Some("second-refresh"));
    }

    #[cfg(not(feature = "password"))]
    #[tokio::test]
    async fn password_grant_requires_password_feature() {
        let client = app(serde_json::json!({}), vec![]);
        assert_eq!(
            client
                .acquire_token_by_password("alice", "password", None)
                .await
                .err(),
            Some(Error::UnsupportedFactor)
        );
    }

    #[cfg(all(feature = "password", not(feature = "totp")))]
    #[tokio::test]
    async fn password_grant_rejects_totp_without_its_feature() {
        let client = app(serde_json::json!({}), vec![]);
        assert_eq!(
            client
                .acquire_token_by_password("alice", "password", Some("123456"))
                .await
                .err(),
            Some(Error::UnsupportedFactor)
        );
    }

    const LOGIN_PAGE: &str = include_str!("../tests/fixtures/keycloak/base/login.html");
    const V2_LOGIN_PAGE: &str = include_str!("../tests/fixtures/keycloak/keycloak.v2/login.html");
    const CODE_PAGE: &str = include_str!("../tests/fixtures/keycloak/base/login-otp-devices.html");
    #[cfg(feature = "totp")]
    const V2_CODE_PAGE: &str =
        include_str!("../tests/fixtures/keycloak/keycloak.v2/login-otp-devices.html");
    const WRONG_PASSWORD_PAGE: &str =
        include_str!("../tests/fixtures/keycloak/keycloak.v2/login-wrong-password.html");
    const BASE_ALTERNATE_LOGIN: &str =
        include_str!("../tests/fixtures/keycloak/base/login-try-another-way.html");
    const V2_ALTERNATE_LOGIN: &str =
        include_str!("../tests/fixtures/keycloak/keycloak.v2/login-try-another-way.html");
    const BASE_METHODS: &str =
        include_str!("../tests/fixtures/keycloak/base/select-authenticator.html");
    const V2_METHODS: &str =
        include_str!("../tests/fixtures/keycloak/keycloak.v2/select-authenticator.html");
    const NIGHTLY_METHODS: &str =
        include_str!("../tests/fixtures/keycloak/nightly/select-authenticator.html");
    const KEYCLOAK: &str = "https://keycloak.test:8443/realms/himmelcloak-test";
    const FIRST_DEVICE: &str = "00000000-0000-4000-8000-000000000001";
    const SECOND_DEVICE: &str = "00000000-0000-4000-8000-000000000002";

    /// Stand-in factor handlers, built the way the password and one-time-code slices will be:
    /// the login page asks `Username` then `Password`, and the code page asks for a code.
    #[derive(Default)]
    struct Stub {
        asks_nothing: bool,
        refuses_answers: bool,
    }

    impl Factors for Stub {
        fn for_page(&self, _kind: &PageKind) -> Option<&dyn PageFactor> {
            Some(self)
        }
    }

    impl PageFactor for Stub {
        fn challenges(&self, kind: &PageKind, login_hint: Option<&str>) -> Result<Vec<Challenge>> {
            Ok(match kind {
                _ if self.asks_nothing => Vec::new(),
                PageKind::UsernamePassword { .. } if login_hint.is_some() => {
                    vec![Challenge::Password]
                }
                PageKind::OneTimeCode { devices, .. } => vec![Challenge::OneTimeCode {
                    devices: devices
                        .iter()
                        .map(|device| OtpDevice::new(device.id.clone(), device.label.clone()))
                        .collect(),
                }],
                _ => vec![Challenge::Username, Challenge::Password],
            })
        }

        fn fields(
            &self,
            _kind: &PageKind,
            answers: &[Answer],
        ) -> Result<Vec<(String, Zeroizing<String>)>> {
            if self.refuses_answers {
                return Err(Error::Protocol("stub refused the answers"));
            }
            let field =
                |name: &str, value: &str| (name.to_owned(), Zeroizing::new(value.to_owned()));
            let mut fields = Vec::new();
            for answer in answers {
                match answer {
                    Answer::Username(name) => fields.push(field("username", name)),
                    Answer::Password(password) => fields.push(field("password", password)),
                    Answer::OneTimeCode { code, device } => {
                        fields.push(field("otp", code));
                        fields.extend(
                            device
                                .as_deref()
                                .map(|id| field("selectedCredentialId", id)),
                        );
                    }
                    _ => unreachable!("the stub asks only for these answers"),
                }
            }
            Ok(fields)
        }
    }

    fn page(html: &str) -> Result<Response> {
        reply(200, html)
    }

    fn redirect(location: &str) -> Result<Response> {
        Ok(Response {
            status: 302,
            headers: vec![("Location".to_owned(), location.to_owned())],
            body: Vec::new(),
            cookies: Vec::new(),
        })
    }

    /// A Keycloak that serves `replies` in order and records each request. The login's nonce
    /// matches the signed ID token fixture.
    fn keycloak(
        time_limit: Duration,
        replies: impl FnOnce(&AuthFlow) -> Vec<Result<Response>>,
    ) -> (PublicClientApplication, Arc<TokenEndpoint>, AuthFlow) {
        let fixture = nonce_fixture();
        let flow = AuthFlow::with_nonce(time_limit, FIXTURE_NONCE).unwrap();
        let (mut client, endpoint) = token_app(fixture["jwk"].clone(), replies(&flow));
        client.metadata.authorization_endpoint =
            Url::parse(&format!("{KEYCLOAK}/protocol/openid-connect/auth")).unwrap();
        (client, endpoint, flow)
    }

    fn callback_for(flow: &AuthFlow) -> String {
        format!(
            "{CALLBACK}?state={}&code=synthetic-code",
            flow.oauth_state()
        )
    }

    /// Keycloak's side of a username, password, and one-time-code login.
    fn two_factor_login(flow: &AuthFlow) -> Vec<Result<Response>> {
        let fixture = nonce_fixture();
        vec![
            page(LOGIN_PAGE),
            page(CODE_PAGE),
            redirect(&format!(
                "{KEYCLOAK}/login-actions/authenticate?execution=next"
            )),
            redirect(&callback_for(flow)),
            reply(200, &token_response(&fixture["token"])),
        ]
    }

    fn sent(endpoint: &TokenEndpoint) -> Vec<(String, String)> {
        endpoint.sent.lock().unwrap().clone()
    }

    fn posted(body: &str) -> HashMap<String, String> {
        form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect()
    }

    fn code(device: Option<&str>) -> Answer {
        Answer::OneTimeCode {
            code: "123456".to_owned(),
            device: device.map(str::to_owned),
        }
    }

    fn challenge(step: Result<AuthStep>) -> Challenge {
        match step {
            Ok(AuthStep::Challenge(challenge)) => challenge,
            Ok(_) => panic!("expected a challenge"),
            Err(error) => panic!("expected a challenge, got {error:?}"),
        }
    }

    #[cfg(feature = "totp")]
    #[tokio::test]
    async fn trying_another_way_discards_queued_answers_and_completes_an_otp_login() {
        for (login, methods_page, otp_page) in [
            (BASE_ALTERNATE_LOGIN, BASE_METHODS, CODE_PAGE),
            (V2_ALTERNATE_LOGIN, V2_METHODS, V2_CODE_PAGE),
            (BASE_ALTERNATE_LOGIN, NIGHTLY_METHODS, CODE_PAGE),
        ] {
            let (client, endpoint, mut flow) = keycloak(DEFAULT_LOGIN_TIMEOUT, |flow| {
                let fixture = nonce_fixture();
                vec![
                    page(login),
                    page(methods_page),
                    page(otp_page),
                    redirect(&callback_for(flow)),
                    reply(200, &token_response(&fixture["token"])),
                ]
            });
            assert!(matches!(
                challenge(driver::begin(&client, &Builtin, &Start::default(), &mut flow).await),
                Challenge::Username
            ));
            assert!(flow.can_try_another_way());
            assert!(matches!(
                challenge(
                    client
                        .continue_auth_flow(&mut flow, Answer::Username("abandoned-user".into()))
                        .await
                ),
                Challenge::Password
            ));
            assert_eq!(sent(&endpoint).len(), 1);
            let state = flow.oauth_state().to_owned();
            let nonce = flow.nonce().to_owned();
            let verifier = flow.pkce_verifier().to_owned();
            let deadline = flow.deadline();
            let bound_client = flow.client.clone();

            let Challenge::ChooseMethod { methods } = challenge(
                client
                    .continue_auth_flow(&mut flow, Answer::TryAnotherWay)
                    .await,
            ) else {
                panic!("trying another way must present the server's methods");
            };
            assert_eq!(
                methods
                    .iter()
                    .map(|method| method.id.as_str())
                    .collect::<Vec<_>>(),
                ["password-execution", "otp-execution"]
            );
            assert!(!flow.can_try_another_way());
            assert!(flow.is_active());
            assert_eq!(flow.oauth_state(), state);
            assert_eq!(flow.nonce(), nonce);
            assert_eq!(flow.pkce_verifier(), verifier);
            assert_eq!(flow.deadline(), deadline);
            assert_eq!(flow.client, bound_client);
            assert!(matches!(
                challenge(
                    client
                        .continue_auth_flow(&mut flow, Answer::ChooseMethod("otp-execution".into()))
                        .await
                ),
                Challenge::OneTimeCode { .. }
            ));
            let Ok(AuthStep::Complete(tokens)) = client
                .continue_auth_flow(&mut flow, code(Some(SECOND_DEVICE)))
                .await
            else {
                panic!("the selected OTP method must complete the login");
            };
            assert_eq!(tokens.verified_subject.as_deref(), Some("alice"));
            let requests = sent(&endpoint);
            assert_eq!(requests.len(), 5);
            assert_eq!(requests[1].1, "tryAnotherWay=on");
            assert_eq!(requests[2].1, "authenticationExecution=otp-execution");
            let otp = posted(&requests[3].1);
            assert_eq!(otp.len(), 2);
            assert_eq!(otp["otp"], "123456");
            assert_eq!(otp["selectedCredentialId"], SECOND_DEVICE);
            assert_eq!(posted(&requests[4].1)["code"], "synthetic-code");
            assert!(!flow.can_try_another_way());
            assert!(flow.pending.is_none());
        }
    }

    #[tokio::test]
    async fn choosing_password_starts_with_fresh_answers_for_the_selected_page() {
        for (login, methods_page, password_page) in [
            (BASE_ALTERNATE_LOGIN, BASE_METHODS, LOGIN_PAGE),
            (V2_ALTERNATE_LOGIN, V2_METHODS, V2_LOGIN_PAGE),
            (BASE_ALTERNATE_LOGIN, NIGHTLY_METHODS, LOGIN_PAGE),
        ] {
            let (client, endpoint, mut flow) = keycloak(DEFAULT_LOGIN_TIMEOUT, |flow| {
                let fixture = nonce_fixture();
                vec![
                    page(login),
                    page(methods_page),
                    page(password_page),
                    redirect(&callback_for(flow)),
                    reply(200, &token_response(&fixture["token"])),
                ]
            });
            driver::begin(&client, &Builtin, &Start::default(), &mut flow)
                .await
                .unwrap();
            client
                .continue_auth_flow(&mut flow, Answer::Username("abandoned-user".into()))
                .await
                .unwrap();
            assert!(matches!(
                challenge(
                    client
                        .continue_auth_flow(&mut flow, Answer::TryAnotherWay)
                        .await
                ),
                Challenge::ChooseMethod { .. }
            ));
            assert!(matches!(
                challenge(
                    client
                        .continue_auth_flow(
                            &mut flow,
                            Answer::ChooseMethod("password-execution".into()),
                        )
                        .await
                ),
                Challenge::Username
            ));
            assert!(!flow.can_try_another_way());
            assert!(matches!(
                challenge(
                    client
                        .continue_auth_flow(&mut flow, Answer::Username("alice".into()))
                        .await
                ),
                Challenge::Password
            ));
            let Ok(AuthStep::Complete(tokens)) = client
                .continue_auth_flow(&mut flow, Answer::Password("new-password".into()))
                .await
            else {
                panic!("the selected password method must complete the login");
            };
            assert_eq!(tokens.verified_subject.as_deref(), Some("alice"));
            let requests = sent(&endpoint);
            assert_eq!(requests.len(), 5);
            assert_eq!(requests[1].1, "tryAnotherWay=on");
            assert_eq!(requests[2].1, "authenticationExecution=password-execution");
            let login = posted(&requests[3].1);
            assert_eq!(login.len(), 3);
            assert_eq!(login["username"], "alice");
            assert_eq!(login["password"], "new-password");
            assert_eq!(login["credentialId"], "");
        }
    }

    #[tokio::test]
    async fn unknown_and_stale_method_ids_are_rejected_before_posting() {
        for stale in [false, true] {
            let updated = BASE_METHODS.replace("otp-execution", "new-otp-execution");
            let (client, endpoint, mut flow) = keycloak(DEFAULT_LOGIN_TIMEOUT, |_| {
                let mut responses = vec![page(BASE_ALTERNATE_LOGIN), page(BASE_METHODS)];
                if stale {
                    responses.extend([page(BASE_ALTERNATE_LOGIN), page(&updated)]);
                }
                responses
            });
            driver::begin(&client, &Builtin, &Start::default(), &mut flow)
                .await
                .unwrap();
            client
                .continue_auth_flow(&mut flow, Answer::TryAnotherWay)
                .await
                .unwrap();
            if stale {
                client
                    .continue_auth_flow(
                        &mut flow,
                        Answer::ChooseMethod("password-execution".into()),
                    )
                    .await
                    .unwrap();
                client
                    .continue_auth_flow(&mut flow, Answer::TryAnotherWay)
                    .await
                    .unwrap();
            }
            let before = sent(&endpoint).len();
            let method = if stale {
                "otp-execution"
            } else {
                "unknown-execution"
            };
            assert_eq!(
                client
                    .continue_auth_flow(&mut flow, Answer::ChooseMethod(method.into()))
                    .await
                    .err(),
                Some(Error::Protocol("method not offered"))
            );
            assert_eq!(sent(&endpoint).len(), before);
            assert!(!flow.is_active());
            assert!(flow.pending.is_none() && flow.jar.is_empty());
        }
    }

    #[tokio::test]
    async fn trying_another_way_without_an_advertised_form_never_posts() {
        for queued_username in [false, true] {
            let (client, endpoint, mut flow) =
                keycloak(DEFAULT_LOGIN_TIMEOUT, |_| vec![page(LOGIN_PAGE)]);
            driver::begin(&client, &Builtin, &Start::default(), &mut flow)
                .await
                .unwrap();
            if queued_username {
                client
                    .continue_auth_flow(&mut flow, Answer::Username("alice".into()))
                    .await
                    .unwrap();
            }
            assert!(!flow.can_try_another_way());
            assert!(matches!(
                client
                    .continue_auth_flow(&mut flow, Answer::TryAnotherWay)
                    .await,
                Err(Error::Protocol(_))
            ));
            assert_eq!(sent(&endpoint).len(), 1);
            assert!(flow.pending.is_none() && flow.jar.is_empty());
            assert!(!flow.is_active());
        }
    }

    #[tokio::test]
    async fn cancelled_or_expired_navigation_cannot_send_another_request() {
        for expired in [false, true] {
            let (client, endpoint, mut flow) =
                keycloak(DEFAULT_LOGIN_TIMEOUT, |_| vec![page(BASE_ALTERNATE_LOGIN)]);
            driver::begin(&client, &Builtin, &Start::default(), &mut flow)
                .await
                .unwrap();
            assert!(flow.can_try_another_way());
            let expected = if expired {
                let mut ended = AuthFlow::new(Duration::ZERO).unwrap();
                ended.pending = flow.pending.take();
                ended.client = flow.client.clone();
                flow = ended;
                Error::Expired
            } else {
                flow.cancel();
                Error::Cancelled
            };
            assert_eq!(
                client
                    .continue_auth_flow(&mut flow, Answer::TryAnotherWay)
                    .await
                    .err(),
                Some(expected)
            );
            assert!(!flow.can_try_another_way());
            assert_eq!(sent(&endpoint).len(), 1);
            assert!(flow.pending.is_none() && flow.jar.is_empty());
        }
    }

    #[tokio::test]
    async fn another_client_cannot_navigate_a_login_to_its_own_method_page() {
        let (client, endpoint, mut flow) =
            keycloak(DEFAULT_LOGIN_TIMEOUT, |_| vec![page(BASE_ALTERNATE_LOGIN)]);
        driver::begin(&client, &Builtin, &Start::default(), &mut flow)
            .await
            .unwrap();
        assert!(flow.can_try_another_way());
        let (mut other, other_endpoint) = token_app(json!({}), Vec::new());
        other.config.client_id = "another-client".into();
        assert_eq!(
            other
                .continue_auth_flow(&mut flow, Answer::TryAnotherWay)
                .await
                .err(),
            Some(Error::Protocol("login flow belongs to another client"))
        );
        assert_eq!(sent(&endpoint).len(), 1);
        assert!(sent(&other_endpoint).is_empty());
        assert!(!flow.can_try_another_way());
        assert!(flow.pending.is_none() && flow.jar.is_empty());
    }

    struct StalledNavigation(Arc<TokenEndpoint>);

    impl HttpTransport for StalledNavigation {
        fn send(
            &self,
            request: Request,
        ) -> Pin<Box<dyn Future<Output = Result<Response>> + Send + '_>> {
            if matches!(request.method, Method::Post) {
                self.0.sent.lock().unwrap().push((
                    request.url.to_string(),
                    String::from_utf8(request.body.clone()).unwrap(),
                ));
                Box::pin(std::future::pending())
            } else {
                self.0.send(request)
            }
        }
    }

    #[tokio::test]
    async fn dropping_an_inflight_navigation_fails_the_login_and_discards_its_answers() {
        let (client, endpoint, mut flow) =
            keycloak(DEFAULT_LOGIN_TIMEOUT, |_| vec![page(BASE_ALTERNATE_LOGIN)]);
        let mut stalled = app_with(
            nonce_fixture()["jwk"].clone(),
            Arc::new(StalledNavigation(endpoint.clone())),
        );
        stalled.metadata = client.metadata.clone();
        driver::begin(&stalled, &Builtin, &Start::default(), &mut flow)
            .await
            .unwrap();
        stalled
            .continue_auth_flow(&mut flow, Answer::Username("abandoned-user".into()))
            .await
            .unwrap();
        let navigation = stalled.continue_auth_flow(&mut flow, Answer::TryAnotherWay);
        assert!(tokio::time::timeout(Duration::from_millis(10), navigation)
            .await
            .is_err());
        assert_eq!(sent(&endpoint).len(), 2);
        assert_eq!(sent(&endpoint)[1].1, "tryAnotherWay=on");
        assert_eq!(
            flow.ensure_active().err(),
            Some(Error::Protocol("login flow failed"))
        );
        assert!(flow.pending.is_none() && flow.jar.is_empty());
        assert!(!flow.can_try_another_way());
        assert_eq!(
            stalled
                .continue_auth_flow(&mut flow, Answer::TryAnotherWay)
                .await
                .err(),
            Some(Error::Protocol("login flow failed"))
        );
        assert_eq!(sent(&endpoint).len(), 2);
    }

    #[tokio::test]
    async fn the_password_handler_completes_a_login_through_the_driver() {
        let (client, endpoint, mut flow) = keycloak(DEFAULT_LOGIN_TIMEOUT, |flow| {
            let fixture = nonce_fixture();
            vec![
                page(LOGIN_PAGE),
                redirect(&callback_for(flow)),
                reply(200, &token_response(&fixture["token"])),
            ]
        });
        let first = driver::begin(&client, &Builtin, &Start::default(), &mut flow).await;
        assert!(matches!(challenge(first), Challenge::Username));
        let next = driver::advance(
            &client,
            &Builtin,
            &mut flow,
            Answer::Username("alice".into()),
        );
        assert!(matches!(challenge(next.await), Challenge::Password));
        let password = Answer::Password("synthetic-password".into());
        let Ok(AuthStep::Complete(tokens)) =
            driver::advance(&client, &Builtin, &mut flow, password).await
        else {
            panic!("the password page must lead to the callback");
        };
        assert_eq!(tokens.verified_subject.as_deref(), Some("alice"));
        // Charter Table 2: the answers plus the page's own credentialId.
        let form = posted(&sent(&endpoint)[1].1);
        assert_eq!(form["username"], "alice");
        assert_eq!(form["password"], "synthetic-password");
        assert_eq!(form["credentialId"], "");
        assert_eq!(form.len(), 3);
    }

    #[tokio::test]
    async fn a_login_hint_skips_the_username_challenge() {
        let (client, _, mut flow) = keycloak(DEFAULT_LOGIN_TIMEOUT, |_| vec![page(LOGIN_PAGE)]);
        let start = Start {
            login_hint: Some("alice".to_owned()),
            ..Start::default()
        };
        let first = driver::begin(&client, &Builtin, &start, &mut flow).await;
        assert!(matches!(challenge(first), Challenge::Password));
    }

    #[tokio::test]
    async fn a_wrong_password_ends_the_login_as_failed() {
        let (client, endpoint, _) = keycloak(DEFAULT_LOGIN_TIMEOUT, |_| {
            vec![page(LOGIN_PAGE), page(WRONG_PASSWORD_PAGE)]
        });
        let (mut flow, first) = client.initiate_auth_flow(Start::default()).await.unwrap();
        assert!(matches!(challenge(Ok(first)), Challenge::Username));
        let next = client
            .continue_auth_flow(&mut flow, Answer::Username("alice".into()))
            .await;
        assert!(matches!(challenge(next), Challenge::Password));
        let step = client
            .continue_auth_flow(&mut flow, Answer::Password("wrong-password".into()))
            .await;
        let Ok(AuthStep::Failed { reason }) = step else {
            panic!("a wrong password must end the login as failed");
        };
        assert_eq!(reason, "Invalid username or password.");
        // The login is over: nothing more is sent, and later answers are refused.
        assert!(!flow.is_active());
        assert_eq!(
            client
                .continue_auth_flow(&mut flow, Answer::Password("again".into()))
                .await
                .err(),
            Some(Error::Protocol("login flow failed"))
        );
        assert_eq!(sent(&endpoint).len(), 2);
    }

    #[tokio::test]
    async fn a_stub_two_factor_login_runs_the_contract_end_to_end() {
        let (client, endpoint, mut flow) = keycloak(DEFAULT_LOGIN_TIMEOUT, two_factor_login);
        let stub = Stub::default();

        let first = driver::begin(&client, &stub, &Start::default(), &mut flow).await;
        assert!(matches!(challenge(first), Challenge::Username));
        let requests = sent(&endpoint);
        assert_eq!(requests.len(), 1);
        let asked = Url::parse(&requests[0].0).unwrap();
        assert_eq!(
            asked.path(),
            "/realms/himmelcloak-test/protocol/openid-connect/auth"
        );
        assert!(asked
            .query_pairs()
            .any(|(name, value)| name == "state" && value == flow.oauth_state()));

        let next = driver::advance(
            &client,
            &stub,
            &mut flow,
            Answer::Username("alice".to_owned()),
        )
        .await;
        assert!(matches!(challenge(next), Challenge::Password));
        assert_eq!(
            sent(&endpoint).len(),
            1,
            "the page is posted once, after both answers"
        );

        let next =
            driver::advance(&client, &stub, &mut flow, Answer::Password("pw".to_owned())).await;
        let Challenge::OneTimeCode { devices } = challenge(next) else {
            panic!("expected the code page");
        };
        let ids: Vec<_> = devices.iter().map(|device| device.id.as_str()).collect();
        assert_eq!(ids, [FIRST_DEVICE, SECOND_DEVICE]);
        let login = posted(&sent(&endpoint)[1].1);
        assert_eq!(login["username"], "alice");
        assert_eq!(login["password"], "pw");

        let done = driver::advance(&client, &stub, &mut flow, code(Some(SECOND_DEVICE))).await;
        let Ok(AuthStep::Complete(tokens)) = done else {
            panic!("the callback must complete the login");
        };
        assert_eq!(tokens.verified_subject.as_deref(), Some("alice"));
        let requests = sent(&endpoint);
        let otp = posted(&requests[2].1);
        assert_eq!(otp["otp"], "123456");
        assert_eq!(otp["selectedCredentialId"], SECOND_DEVICE);
        assert!(requests[3]
            .0
            .ends_with("/login-actions/authenticate?execution=next"));
        assert_eq!(posted(&requests[4].1)["code"], "synthetic-code");
        assert_eq!(requests.len(), 5);
        assert_eq!(
            flow.ensure_active().err(),
            Some(Error::Protocol("login flow already finished"))
        );
    }

    #[tokio::test]
    async fn a_wrong_answer_at_any_step_ends_the_login_before_sending() {
        let mismatch = Error::Protocol("answer does not match the challenge");
        let cases = [
            (vec![], Answer::Acknowledge, mismatch.clone()),
            (
                vec![Answer::Username("alice".to_owned())],
                Answer::Username("alice".to_owned()),
                mismatch.clone(),
            ),
            (
                vec![
                    Answer::Username("alice".to_owned()),
                    Answer::Password("pw".to_owned()),
                ],
                Answer::Password("pw".to_owned()),
                mismatch.clone(),
            ),
            (
                vec![
                    Answer::Username("alice".to_owned()),
                    Answer::Password("pw".to_owned()),
                ],
                code(None),
                mismatch,
            ),
            (
                vec![
                    Answer::Username("alice".to_owned()),
                    Answer::Password("pw".to_owned()),
                ],
                code(Some("another-device")),
                Error::Protocol("device not offered by the page"),
            ),
        ];
        for (answers, wrong, expected) in cases {
            let (client, endpoint, mut flow) = keycloak(DEFAULT_LOGIN_TIMEOUT, two_factor_login);
            let stub = Stub::default();
            driver::begin(&client, &stub, &Start::default(), &mut flow)
                .await
                .unwrap();
            for answer in answers {
                driver::advance(&client, &stub, &mut flow, answer)
                    .await
                    .unwrap();
            }
            let before = sent(&endpoint).len();
            assert_eq!(
                driver::advance(&client, &stub, &mut flow, wrong)
                    .await
                    .err(),
                Some(expected)
            );
            assert_eq!(sent(&endpoint).len(), before);
            assert_eq!(
                flow.ensure_active().err(),
                Some(Error::Protocol("login flow failed"))
            );
            assert!(flow.jar.is_empty() && flow.pending.is_none());
        }
    }

    #[tokio::test]
    async fn an_ended_or_idle_login_takes_no_answer() {
        let (client, endpoint, mut finished) = keycloak(DEFAULT_LOGIN_TIMEOUT, two_factor_login);
        let stub = Stub::default();
        driver::begin(&client, &stub, &Start::default(), &mut finished)
            .await
            .unwrap();
        for answer in [
            Answer::Username("alice".to_owned()),
            Answer::Password("pw".to_owned()),
            code(Some(FIRST_DEVICE)),
        ] {
            driver::advance(&client, &stub, &mut finished, answer)
                .await
                .unwrap();
        }
        let mut cancelled = AuthFlow::new(DEFAULT_LOGIN_TIMEOUT).unwrap();
        cancelled.cancel();
        let mut expired = AuthFlow::new(Duration::ZERO).unwrap();
        let mut failed = AuthFlow::new(DEFAULT_LOGIN_TIMEOUT).unwrap();
        failed.fail();
        let mut idle = AuthFlow::new(DEFAULT_LOGIN_TIMEOUT).unwrap();
        let before = sent(&endpoint).len();
        for (flow, expected) in [
            (
                &mut finished,
                Error::Protocol("login flow already finished"),
            ),
            (&mut cancelled, Error::Cancelled),
            (&mut expired, Error::Expired),
            (&mut failed, Error::Protocol("login flow failed")),
            (
                &mut idle,
                Error::Protocol("no challenge is waiting for an answer"),
            ),
        ] {
            assert_eq!(
                client
                    .continue_auth_flow(flow, Answer::Acknowledge)
                    .await
                    .err(),
                Some(expected)
            );
            assert!(!flow.is_active());
        }
        assert_eq!(sent(&endpoint).len(), before);
    }

    #[tokio::test]
    async fn a_login_that_runs_out_of_time_between_challenges_is_refused() {
        let (client, endpoint, mut flow) = keycloak(Duration::from_millis(200), two_factor_login);
        let stub = Stub::default();
        driver::begin(&client, &stub, &Start::default(), &mut flow)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            driver::advance(
                &client,
                &stub,
                &mut flow,
                Answer::Username("alice".to_owned())
            )
            .await
            .err(),
            Some(Error::Expired)
        );
        assert_eq!(sent(&endpoint).len(), 1);
        assert!(flow.jar.is_empty() && flow.pending.is_none());
    }

    #[tokio::test]
    async fn keycloak_responses_the_login_cannot_follow_end_it() {
        let elsewhere = "https://elsewhere.test/realms/himmelcloak-test/login";
        let hop = format!("{KEYCLOAK}/login-actions/required-action");
        let cases: [(Vec<Result<Response>>, Error, usize); 5] = [
            (
                vec![page("<html><body>Something went wrong</body></html>")],
                Error::Protocol("unknown login page"),
                1,
            ),
            (vec![reply(500, LOGIN_PAGE)], Error::HttpStatus(500), 1),
            (
                vec![redirect(elsewhere)],
                Error::Protocol("unexpected redirect"),
                1,
            ),
            (
                (0..=5).map(|_| redirect(&hop)).collect(),
                Error::Protocol("too many redirects"),
                6,
            ),
            (
                vec![redirect(&format!("{CALLBACK}?state=another-login&code=c"))],
                Error::Protocol("callback state mismatch"),
                1,
            ),
        ];
        for (replies, expected, requests) in cases {
            let (client, endpoint, mut flow) = keycloak(DEFAULT_LOGIN_TIMEOUT, |_| replies);
            assert_eq!(
                driver::begin(&client, &Stub::default(), &Start::default(), &mut flow)
                    .await
                    .err(),
                Some(expected)
            );
            assert_eq!(sent(&endpoint).len(), requests);
            assert_eq!(
                flow.ensure_active().err(),
                Some(Error::Protocol("login flow failed"))
            );
        }
    }

    fn repeating(location: &str) -> Result<Response> {
        let mut response = redirect(location)?;
        response.status = 307;
        Ok(response)
    }

    #[tokio::test]
    async fn a_repeating_redirect_is_followed_after_a_get_but_not_after_a_post() {
        let hop = format!("{KEYCLOAK}/login-actions/authenticate?execution=next");
        let (client, endpoint, mut flow) = keycloak(DEFAULT_LOGIN_TIMEOUT, |_| {
            vec![repeating(&hop), page(LOGIN_PAGE), repeating(&hop)]
        });
        let stub = Stub::default();
        let first = driver::begin(&client, &stub, &Start::default(), &mut flow).await;
        assert!(matches!(challenge(first), Challenge::Username));
        driver::advance(
            &client,
            &stub,
            &mut flow,
            Answer::Username("alice".to_owned()),
        )
        .await
        .unwrap();
        assert_eq!(
            driver::advance(&client, &stub, &mut flow, Answer::Password("pw".to_owned()))
                .await
                .err(),
            Some(Error::Protocol("unexpected redirect"))
        );
        assert_eq!(sent(&endpoint).len(), 3);
        assert!(!flow.is_active());
    }

    #[tokio::test]
    async fn a_repeating_redirect_after_a_post_is_refused_even_to_the_callback() {
        for status in [307, 308] {
            let (client, endpoint, mut flow) = keycloak(DEFAULT_LOGIN_TIMEOUT, |flow| {
                let mut back = repeating(&callback_for(flow)).unwrap();
                back.status = status;
                let fixture = nonce_fixture();
                vec![
                    page(LOGIN_PAGE),
                    Ok(back),
                    reply(200, &token_response(&fixture["token"])),
                ]
            });
            let stub = Stub::default();
            let first = driver::begin(&client, &stub, &Start::default(), &mut flow).await;
            assert!(matches!(challenge(first), Challenge::Username));
            driver::advance(
                &client,
                &stub,
                &mut flow,
                Answer::Username("alice".to_owned()),
            )
            .await
            .unwrap();
            assert_eq!(
                driver::advance(&client, &stub, &mut flow, Answer::Password("pw".to_owned()))
                    .await
                    .err(),
                Some(Error::Protocol("unexpected redirect")),
                "{status}"
            );
            assert_eq!(sent(&endpoint).len(), 2, "{status}");
            assert_eq!(
                flow.ensure_active().err(),
                Some(Error::Protocol("login flow failed"))
            );
        }
    }

    /// Answers after `delay`, like a slow Keycloak.
    struct Slow(Duration, Arc<TokenEndpoint>);

    impl HttpTransport for Slow {
        fn send(
            &self,
            request: Request,
        ) -> Pin<Box<dyn Future<Output = Result<Response>> + Send + '_>> {
            let reply = self.1.send(request);
            let delay = self.0;
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                reply.await
            })
        }
    }

    /// Answers form posts after `delay`, like a Keycloak slow to check a password.
    struct SlowPosts(Duration, Arc<TokenEndpoint>);

    impl HttpTransport for SlowPosts {
        fn send(
            &self,
            request: Request,
        ) -> Pin<Box<dyn Future<Output = Result<Response>> + Send + '_>> {
            let delay = match request.method {
                Method::Post => self.0,
                Method::Get => Duration::ZERO,
            };
            let reply = self.1.send(request);
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                reply.await
            })
        }
    }

    #[tokio::test]
    async fn a_repeating_redirect_that_arrives_after_the_time_limit_reports_expiry() {
        for status in [307, 308] {
            let (client, endpoint, mut flow) = keycloak(Duration::from_millis(100), |flow| {
                let mut back = repeating(&callback_for(flow)).unwrap();
                back.status = status;
                vec![page(LOGIN_PAGE), Ok(back)]
            });
            let mut slow = app_with(
                nonce_fixture()["jwk"].clone(),
                Arc::new(SlowPosts(Duration::from_millis(200), endpoint.clone())),
            );
            slow.metadata = client.metadata.clone();
            let stub = Stub::default();
            let first = driver::begin(&slow, &stub, &Start::default(), &mut flow).await;
            assert!(matches!(challenge(first), Challenge::Username));
            driver::advance(
                &slow,
                &stub,
                &mut flow,
                Answer::Username("alice".to_owned()),
            )
            .await
            .unwrap();
            assert_eq!(
                driver::advance(&slow, &stub, &mut flow, Answer::Password("pw".to_owned()))
                    .await
                    .err(),
                Some(Error::Expired),
                "{status}"
            );
            assert_eq!(sent(&endpoint).len(), 2, "{status}");
            assert_eq!(flow.ensure_active().err(), Some(Error::Expired));
        }
    }

    #[tokio::test]
    async fn a_page_that_arrives_after_the_time_limit_is_not_presented() {
        let (client, endpoint, mut flow) =
            keycloak(Duration::from_millis(100), |_| vec![page(LOGIN_PAGE)]);
        let mut slow = app_with(
            nonce_fixture()["jwk"].clone(),
            Arc::new(Slow(Duration::from_millis(200), endpoint.clone())),
        );
        slow.metadata = client.metadata.clone();
        assert_eq!(
            driver::begin(&slow, &Stub::default(), &Start::default(), &mut flow)
                .await
                .err(),
            Some(Error::Expired)
        );
        assert_eq!(sent(&endpoint).len(), 1);
        assert!(flow.jar.is_empty() && flow.pending.is_none());
    }

    #[tokio::test]
    async fn only_the_client_that_began_a_login_can_continue_it() {
        let (client, endpoint, mut flow) = keycloak(DEFAULT_LOGIN_TIMEOUT, two_factor_login);
        let stub = Stub::default();
        driver::begin(&client, &stub, &Start::default(), &mut flow)
            .await
            .unwrap();
        let (mut other, other_endpoint) = token_app(json!({}), vec![]);
        other.config.client_id = "another-client".to_owned();
        assert_eq!(
            driver::advance(
                &other,
                &stub,
                &mut flow,
                Answer::Username("alice".to_owned())
            )
            .await
            .err(),
            Some(Error::Protocol("login flow belongs to another client"))
        );
        assert_eq!(sent(&endpoint).len(), 1);
        assert!(sent(&other_endpoint).is_empty());
        assert_eq!(
            flow.ensure_active().err(),
            Some(Error::Protocol("login flow failed"))
        );
    }

    #[tokio::test]
    async fn a_login_hint_reaches_the_factor() {
        let (client, endpoint, mut flow) = keycloak(DEFAULT_LOGIN_TIMEOUT, two_factor_login);
        let start = Start {
            login_hint: Some("alice".to_owned()),
            ..Start::default()
        };
        let first = driver::begin(&client, &Stub::default(), &start, &mut flow).await;
        assert!(matches!(challenge(first), Challenge::Password));
        let asked = Url::parse(&sent(&endpoint)[0].0).unwrap();
        assert!(asked
            .query_pairs()
            .any(|(name, value)| name == "login_hint" && value == "alice"));
    }

    #[tokio::test]
    async fn a_factor_that_fails_ends_the_login() {
        let refusing = Stub {
            refuses_answers: true,
            ..Stub::default()
        };
        let (client, endpoint, mut flow) = keycloak(DEFAULT_LOGIN_TIMEOUT, two_factor_login);
        driver::begin(&client, &refusing, &Start::default(), &mut flow)
            .await
            .unwrap();
        driver::advance(
            &client,
            &refusing,
            &mut flow,
            Answer::Username("alice".to_owned()),
        )
        .await
        .unwrap();
        assert_eq!(
            driver::advance(
                &client,
                &refusing,
                &mut flow,
                Answer::Password("pw".to_owned())
            )
            .await
            .err(),
            Some(Error::Protocol("stub refused the answers"))
        );
        assert_eq!(sent(&endpoint).len(), 1);
        assert!(!flow.is_active());

        let silent = Stub {
            asks_nothing: true,
            ..Stub::default()
        };
        let (client, _, mut flow) = keycloak(DEFAULT_LOGIN_TIMEOUT, two_factor_login);
        assert_eq!(
            driver::begin(&client, &silent, &Start::default(), &mut flow)
                .await
                .err(),
            Some(Error::Protocol("page asks no challenge"))
        );
        assert!(!flow.is_active());
    }

    #[tokio::test]
    async fn initiate_starts_a_login_only_where_a_factor_handles_the_page() {
        let (client, endpoint, _) = keycloak(DEFAULT_LOGIN_TIMEOUT, |_| {
            vec![page(LOGIN_PAGE), page(LOGIN_PAGE), page(CODE_PAGE)]
        });
        let (mut flow, first) = client
            .initiate_with(&Stub::default(), &Start::default())
            .await
            .unwrap();
        assert!(matches!(challenge(Ok(first)), Challenge::Username));
        assert!(flow.is_active());
        // The built-in password handler takes the login page.
        let (mut flow, first) = client.initiate_auth_flow(Start::default()).await.unwrap();
        assert!(matches!(challenge(Ok(first)), Challenge::Username));
        assert!(flow.is_active());
        // The built-in one-time-code handler takes the code page when the build has `totp`.
        let code = client.initiate_auth_flow(Start::default()).await;
        if cfg!(feature = "totp") {
            let (mut flow, first) = code.unwrap();
            assert!(matches!(
                challenge(Ok(first)),
                Challenge::OneTimeCode { .. }
            ));
            assert!(flow.is_active());
        } else {
            assert_eq!(code.err(), Some(Error::UnsupportedFactor));
        }
        assert_eq!(sent(&endpoint).len(), 3);
    }

    #[tokio::test]
    async fn an_abandoned_step_ends_the_login() {
        let mut client = app_with(json!({}), Arc::new(Stalled));
        client.metadata.authorization_endpoint =
            Url::parse(&format!("{KEYCLOAK}/protocol/openid-connect/auth")).unwrap();
        let mut flow = AuthFlow::new(DEFAULT_LOGIN_TIMEOUT).unwrap();
        let stub = Stub::default();
        let start = Start::default();
        let begin = driver::begin(&client, &stub, &start, &mut flow);
        assert!(tokio::time::timeout(Duration::from_millis(10), begin)
            .await
            .is_err());
        assert_eq!(
            flow.ensure_active().err(),
            Some(Error::Protocol("login flow failed"))
        );
    }

    #[tokio::test]
    async fn refetches_jwks_for_a_new_signing_key() {
        let rs: Value =
            serde_json::from_str(include_str!("../tests/fixtures/rs256_id_token.json")).unwrap();
        let es: Value =
            serde_json::from_str(include_str!("../tests/fixtures/es256_id_token.json")).unwrap();
        let tokens = Tokens {
            access_token: String::new(),
            refresh_token: None,
            id_token: Some(rs["token"].as_str().unwrap().to_owned()),
            verified_subject: None,
            verified_issuer: None,
            verified_client_id: None,
            verified_refresh_token: None,
        };
        let good = app(es["jwk"].clone(), vec![response(rs["jwk"].clone())]);
        assert_eq!(
            good.verify_tokens(&tokens, None).await.unwrap()["sub"],
            "alice"
        );

        let stale = app(es["jwk"].clone(), vec![response(es["jwk"].clone())]);
        assert_eq!(
            stale.verify_tokens(&tokens, None).await.err(),
            Some(Error::TokenValidation("unknown key ID"))
        );

        let mut incompatible = rs["jwk"].clone();
        incompatible["keys"][0]["alg"] = json!("RS384");
        let same_id_wrong_algorithm = app(incompatible, vec![response(rs["jwk"].clone())]);
        assert_eq!(
            same_id_wrong_algorithm
                .verify_tokens(&tokens, None)
                .await
                .unwrap()["sub"],
            "alice"
        );
    }
}
