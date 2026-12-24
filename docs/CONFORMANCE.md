# OpenID Connect conformance

**Status: the official OpenID Foundation conformance suite has NOT been run against
NativeSSO**, so OIDC remains behind `NATIVESSO_OIDC_ENABLED` ("experimental"). What
exists is an in-repo end-to-end suite (`internal/httpserver/oidc_e2e_test.go`) that
checks the behaviours the Basic OP profile exercises: discovery, JWKS, the
authorization-code flow with mandatory S256 PKCE, `state`/`nonce`, `auth_time`,
`at_hash`, `prompt`/`max_age`, redirect-URI exactness, error redirection, token
endpoint client authentication, refresh rotation, userinfo, revocation, and
`request`/`request_uri` rejection.

## Running the real suite

The suite is a Java application that needs a browser or automated login and an
HTTPS endpoint it can reach, so it is run by hand:

1. Use the hosted instance at https://www.certification.openid.net/ (free account), or
   build the suite from https://gitlab.com/openid/conformance-suite.
2. Run NativeSSO somewhere the suite can reach over HTTPS, with
   `NATIVESSO_ISSUER=https://<your host>` and `NATIVESSO_OIDC_ENABLED=true`.
3. Register two OIDC applications at `/admin/applications` (confidential, with
   `https://www.certification.openid.net/test/a/<alias>/callback` as redirect URI) for
   the plan's `client` and `client2`, and create a test user.
4. Create the test plan **OpenID Connect Core: Basic Certification Profile Authorization
   server test** (`oidcc-basic-certification-test-plan`), choose `client_secret_basic`
   and "static" client registration, and point it at
   `https://<your host>/.well-known/openid-configuration`.

## Known gaps to expect

* `email_verified` is stored per user: it is `true` only for an address an administrator marked verified (or a trusted social/SAML source vouched for at sign-up), and `false` again as soon as the address changes.
* Consent is never remembered, so `prompt=none` for a signed-in user returns
  `consent_required`.
* No `claims` parameter, request objects, `acr` handling, dynamic registration, or
  implicit/hybrid flows. The Dynamic OP, Config OP, Implicit and Hybrid profiles are out
  of scope; only the Basic profile is a target.
* The suite's automated login needs the login form fields `username` and `password`
  and a consent button; browser automation settings are described in the suite docs.

Passing the suite would justify removing the experimental switch; until a run is
recorded here, treat OIDC as unproven against third-party relying parties.
