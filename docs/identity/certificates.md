# Certificates

> Bring your own CA. hopmail checks certificates and never issues one.

![The ingress passes TLS through untouched; the front end checks the device's chain against your bundle; the store matches it to the password. Services use a separate CA.](../diagrams/certificates.svg)

## Who gets what

| Party | Needs | Must never have |
| --- | --- | --- |
| **Person's device** | Its own certificate and key; your root, only if your servers use it | Another device's key |
| **hopmail** | Device CA bundle, CRL if you keep one; service CA bundle; its own certificate; the names it expects | Any CA's key |
| **Inbound edge, outbound MTA** | A service certificate; the service CA bundle; hopmail's name | The device CA |
| **Ingress** | Nothing | Any key |
| **Identity provider** | Its own certificate; hopmail's public key, if hopmail signs in with one | The device CA, unless it checks device certificates itself |

## Files in, nothing else

| | |
| --- | --- |
| **Trust bundle** | PEM, one or more roots or intermediates |
| **CRL** | PEM or DER, optional |

Anything that can write a file can distribute them: a Kubernetes controller, configuration management, or a job fetching an [EST](../../references/tls/rfc7030.txt) endpoint. An existing per-device CA works unchanged: point hopmail at its bundle and say which name identifies a device.

## Invariants

| | | Because |
| --- | --- | --- |
| **CRT.1** | Client certificates are asked for only on their own host names: `mail-cert.example.org` beside `mail.example.org`, for every protocol | Browsers prompt, and some clients fail |
| **CRT.2** | A certificate alone opens nothing. It narrows [a password](app-passwords.md) | A device is not a person |
| **CRT.3** | Device and service CAs are separate, and neither is accepted for the other | A stolen phone can't pose as the MTA |
| **CRT.4** | Chain, dates, and client or server use are checked every time, and the name or key against what's pinned | |
| **CRT.5** | A bundle that doesn't parse is refused and the last good one stays, with an alert | A bad rollout shouldn't lock everyone out |
| **CRT.6** | An expired CRL refuses the certificates it covers, after alerting ahead | A stale list hides revocations |
| **CRT.7** | Long connections are rechecked when the bundle or CRL changes, and closed when the certificate expires | |
| **CRT.8** | A request for one host name on a connection opened for the other gets `421` | HTTP/2 reuses connections, which would carry a certificate, or its absence, across |
| **CRT.9** | Enrolment moves from `mail` to `mail-cert` with a single-use code, valid 5 minutes, never a shared cookie | A cookie for both names joins what CRT.1 separates |

Prefer certificates that live 30 to 90 days for devices and at most 7 for services, renewed by [ACME](../../references/tls/rfc8555.txt) or your own tool. To cut off one device, [revoke its password](revocation.md): faster than any CRL.

> [!NOTE]
> The mail standard says to ask for a client certificate only if it's enough on its own. We ask for one as a second condition, on names used for nothing else: [DEC.25](../decisions.md#identity).

> [!IMPORTANT]
> TLS ends in the front end, so the store takes its word for the certificate. A front end that's been taken over could claim any, but still needs the password: THR.4.

## If TLS must end at the ingress

![may](../badges/may.svg) For HTTP only, never IMAP or submission. The standard `Client-Cert` header, on a listener of its own, and only when **all** of these hold:

| | hopmail checks | Otherwise |
| --- | --- | --- |
| **CRT.10** | The connection is mutual TLS from the proxy's own pinned name | Anyone inside could name any device |
| **CRT.11** | The header appears exactly once and parses | Ambiguity is how headers are smuggled |
| **CRT.12** | The certificate passes CRT.4 again here | The proxy might not have checked |
| **CRT.13** | A bound password without the header fails | "No certificate" must never mean "no binding" |

The proxy must delete any `Client-Cert` and `Client-Cert-Chain` a client sends. The standard warns that forgetting fails silently, and hopmail can't detect it. A proxy trusted this way can impersonate every device.

## Signing Apple profiles

| | |
| --- | --- |
| Signed by | A certificate the device already trusts; the server's public one will do |
| Contains | Mail, calendar and contact accounts, with that device's own password |
| Handed over | Once, over HTTPS, right after signing in, then forgotten |

Unsigned, it still installs, marked "Not Verified". The signature proves origin; it hides nothing, so a profile is as secret as the password in it.

---
<small>Standards: [X.509 and CRLs](../../references/tls/rfc5280.txt) · [Names](../../references/tls/rfc9525.txt) · [Client-Cert](../../references/identity/rfc9440.txt) · Apple [mail](../../references/discovery/apple-mail.yaml), [CalDAV](../../references/discovery/apple-caldav.yaml), [CardDAV](../../references/discovery/apple-carddav.yaml) · Related: [Network](../security/network.md)</small>
