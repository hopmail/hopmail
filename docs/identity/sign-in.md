# Sign-in

> The provider says who you are. hopmail checks that it said so to hopmail, just now.

![Clients that speak OpenID Connect send short-lived tokens; the rest use an app password made in a browser; the store checks both and keeps asking the provider.](../diagrams/sign-in.svg)

## What the provider must do

| &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | | |
| --- | --- | --- |
| ![must](../badges/must.svg) | Discovery, authorization code with PKCE `S256`, `iss` in the response | One issuer per hopmail |
| ![must](../badges/must.svg) | Signed JWT access tokens with hopmail as audience, living 5 minutes | Or introspection, if its tokens are opaque |
| ![must](../badges/must.svg) | Refresh tokens that fail once the person is disabled | [Revocation](revocation.md) rests on it |
| ![should](../badges/should.svg) | Group ids in a claim, immutable | [Groups](groups.md) |
| ![should](../badges/should.svg) | Back-channel logout | Minutes become seconds |
| ![may](../badges/may.svg) | DPoP | Stolen tokens become useless |

## Clients to register

| Client | Type | Grants | May use |
| --- | --- | --- | --- |
| **hopmail** | Confidential, by signed assertion or mutual TLS | Code, refresh with `offline_access`, not rotated | Nothing itself; it keeps [the grant](revocation.md) behind app passwords and push |
| **hopmail web** | Confidential; tokens stay on the server, the browser holds a cookie | Code | Calendars, contacts, making app passwords. Never mail or sending |
| **hopmail Android** | Public, own redirect | Code, refresh, DPoP | Calendars, contacts |
| **Thunderbird**, and any other | Public, loopback redirect, one per app | Code, refresh | What the config lists for it |

Open self-registration isn't needed. Turn it on only for clients that rely on it.

## Invariants

| | | Because |
| --- | --- | --- |
| **IDN.1** | A person is `iss` + `sub`. Never an email address or a name | Both get reassigned |
| **IDN.2** | A token is accepted only if its signature, `iss`, `aud`, `exp` and type all check, and its `client_id` is listed. ID tokens aren't access tokens | One token, one purpose |
| **IDN.13** | Each listed client names the protocols it may use; the session gets no others. Only the web client can make app passwords | A calendar app's token can't read mail |
| **IDN.3** | Algorithms come from a fixed list. `none` and shared-secret ones aren't on it | The token doesn't choose how it's checked |
| **IDN.4** | A token bound to a key works only with proof of that key, whatever the settings | Otherwise binding is optional for the thief |
| **IDN.5** | Bearer tokens are allowed unless `dpop = "required"` | Few providers bind access tokens |
| **IDN.6** | Clock skew allowed is 30 seconds | |
| **IDN.7** | Signing keys are fetched only from the configured issuer. An unknown key id causes one rate-limited fetch | A token can't name its own judge |
| **IDN.8** | The store checks tokens itself, and its TLS to the provider ends in the store; `egress` only carries the bytes | ARC.11 |
| **IDN.9** | Sign-in fails closed. Only [app passwords](revocation.md) outlive an outage | Tokens are too short-lived to need it |
| **IDN.14** | Sensitive changes need signing in again: hopmail asks with `max_age=0` and the store refuses an `auth_time` over 5 minutes old. They are making an app password, changing one's binding, sharing, exporting everything | A silent redirect through single sign-on proves only that a browser is open |

## Accounts before people

Mail arrives before anyone signs in, so an administrator may create the account first.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> Reserved: administrator names iss + sub, or issues a claim code
  Reserved --> Active: that person signs in
  [*] --> Active: first sign-in, if allowed
  Active --> Refused: provider says no, or grace ends
  Refused --> Active: provider says yes, or signs in
  Active --> Suspended: administrator
  Refused --> Suspended: administrator
  Suspended --> Active: administrator only
```

| | | Because |
| --- | --- | --- |
| **IDN.10** | A reserved account receives mail and can't be opened | |
| **IDN.11** | It's claimed by the exact `iss` + `sub`, or by a single-use code. A matching email address proves nothing | Whoever can edit their address could take the mailbox |
| **IDN.12** | No account is deleted because of what the provider says | Suspension can be undone |
| **IDN.15** | If the provider is replaced, an administrator issues a single-use code, valid a day, that rebinds an existing account to a new `iss` + `sub`. Its old grants, sessions and app passwords end, and the owner and every administrator are alerted | The one way past IDN.1, so it's loud |

## In mail protocols

| Mechanism | &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | |
| --- | --- | --- |
| `OAUTHBEARER` | ![must](../badges/must.svg) | On failure, points to the provider's configuration |
| `XOAUTH2` | ![must](../badges/must.svg) | Same token, older wrapping, for Thunderbird. Goes when it can |
| `PLAIN` | ![must](../badges/must.svg) | [App passwords](app-passwords.md) only |

Neither OAuth mechanism can carry proof of a key, so a bound token is refused there.

---
<small>Standards: [OIDC](../../references/identity/oidc-core.html), [discovery](../../references/identity/oidc-discovery.html) · OAuth: [framework](../../references/identity/rfc6749.txt), [bearer](../../references/identity/rfc6750.txt), [security](../../references/identity/rfc9700.txt), [PKCE](../../references/identity/rfc7636.txt), [server metadata](../../references/identity/rfc8414.txt), [resource metadata](../../references/identity/rfc9728.txt), [issuer check](../../references/identity/rfc9207.txt), [audience](../../references/identity/rfc8707.txt), [introspection](../../references/identity/rfc7662.txt), [DPoP](../../references/identity/rfc9449.txt), [mutual TLS](../../references/identity/rfc8705.txt), [assertions](../../references/identity/rfc7523.txt) and [their audience](../../references/identity/rfc10070.txt), [native apps](../../references/identity/rfc8252.txt), [browser apps](../../references/identity/rfc10017.txt), [registration](../../references/identity/rfc7591.txt), [mail clients](../../references/identity/draft-ietf-mailmaint-oauth-public-08.txt) · JWT: [token](../../references/identity/rfc7519.txt), [practice](../../references/identity/rfc8725.txt), [as access token](../../references/identity/rfc9068.txt), [signature](../../references/identity/rfc7515.txt), [keys](../../references/identity/rfc7517.txt), [algorithms](../../references/identity/rfc7518.txt), [exact names](../../references/identity/rfc9864.txt) · [SASL](../../references/identity/rfc4422.txt) · [OAUTHBEARER](../../references/identity/rfc7628.txt)</small>
