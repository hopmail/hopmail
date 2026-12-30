# DNS

> Tell the world where your mail goes, who may send it, and to refuse the rest.

Replace `example.org`, `mx.example.org` (inbound), `mail.example.org` (clients), `mail-cert.example.org` (clients [with a certificate](../identity/certificates.md)), `calendar.example.org` (the [web app](../apps/web.md)) and `out.example.org` (outbound MTA). Sign the zone with DNSSEC first: DANE needs it, and everything here is worth more with it.

## Every domain that receives

```dns
example.org.                IN MX    10 mx.example.org.
mx.example.org.             IN A     192.0.2.25
mx.example.org.             IN AAAA  2001:db8::25
_25._tcp.mx.example.org.    IN TLSA  3 1 1 <sha256 of the public key>
_mta-sts.example.org.       IN TXT   "v=STSv1; id=<changes with the policy>"
mta-sts.example.org.        IN CNAME <where the policy is served>
_smtp._tls.example.org.     IN TXT   "v=TLSRPTv1; rua=mailto:tls-reports@example.org"
example.org.                IN CAA   0 issue "<your CA>"
```

| | | Because |
| --- | --- | --- |
| **ZON.1** | Start MTA-STS at `mode: testing`, read the reports, then `enforce` | A mistake in `enforce` stops mail |
| **ZON.2** | A TLSA record names the key, not the certificate. Renew with the same key, or publish the next one a few TTLs ahead | A stale one makes strict senders defer; they never fall back |
| **ZON.3** | The relay logs the MTA-STS id at startup and checks TLSA hourly (kind `tls`) | |

```sh
openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der | sha256sum   # TLSA
```

Same key on renewal: certbot `--reuse-key`; cert-manager `privateKey.rotationPolicy: Never` (the default is `Always` since 1.18, 2025). With the relay, serve `https://mta-sts.<domain>` from its API for each domain, and use an alias for the reports. If the link's Service has another address, give it its own name.

## A domain that only receives

```dns
example.org.                IN TXT   "v=spf1 -all"
_dmarc.example.org.         IN TXT   "v=DMARC1; p=reject; sp=reject; np=reject; adkim=s; aspf=s; rua=mailto:dmarc@example.org"
*._domainkey.example.org.   IN TXT   "v=DKIM1; p="
```

Not for a domain that also sends from elsewhere.

## A domain that sends

```dns
example.org.                IN TXT   "v=spf1 a:out.example.org -all"
r1._domainkey.example.org.  IN TXT   "v=DKIM1; k=rsa; h=sha256; p=<RSA-2048 public key>"
e1._domainkey.example.org.  IN TXT   "v=DKIM1; k=ed25519; h=sha256; p=<Ed25519 public key>"
_dmarc.example.org.         IN TXT   "v=DMARC1; p=none; adkim=s; aspf=s; rua=mailto:dmarc@example.org"
out.example.org.            IN A     192.0.2.26
out.example.org.            IN TXT   "v=spf1 a -all"
```

The address's reverse record must name `out.example.org`, and it must greet with that name.

| | | Because |
| --- | --- | --- |
| **ZON.10** | Two DKIM keys, two selectors, both signing every message | Many receivers still skip Ed25519; RSA alone has no successor in place |
| **ZON.11** | New keys get new selectors. Publish, wait, switch, and empty the old record 14 days later | Mail in flight still verifies |
| **ZON.12** | DMARC goes `none` → `quarantine` → `reject`, a month or more of clean reports at each | |
| **ZON.13** | Domains whose people post to mailing lists may stop at `quarantine` | Lists break signatures; [RFC 9989](../../references/mail-auth/rfc9989.txt) warns of it |

## Finding the server

```dns
mail.example.org.               IN A   192.0.2.10
mail-cert.example.org.          IN A   192.0.2.10
calendar.example.org.           IN A   192.0.2.10
_jmap._tcp.example.org.         IN SRV 0 1 443 mail.example.org.
_imaps._tcp.example.org.        IN SRV 0 1 993 mail.example.org.
_submissions._tcp.example.org.  IN SRV 0 1 465 mail.example.org.
_caldavs._tcp.example.org.      IN SRV 0 1 443 mail.example.org.
_carddavs._tcp.example.org.     IN SRV 0 1 443 mail.example.org.
_imap._tcp.example.org.         IN SRV 0 0 0 .
_submission._tcp.example.org.   IN SRV 0 0 0 .
_pop3._tcp.example.org.         IN SRV 0 0 0 .
_pop3s._tcp.example.org.        IN SRV 0 0 0 .
autoconfig.example.org.         IN CNAME mail.example.org.
ua-auto-config.example.org.     IN CNAME mail.example.org.
_ua-auto-config.example.org.    IN TXT "v=UAAC1; a=sha256; d=<base64 SHA-256 of the published settings>"
```

A target of `.` says the service isn't offered. Nothing advertises `mail-cert.`: it's set where the device's certificate is. Which clients read which: [tested clients](../clients/README.md).

## Names that never get mail

```dns
www.example.org.            IN MX    0 .
www.example.org.            IN TXT   "v=spf1 -all"
```

---
<small>Standards: [SMTP](../../references/smtp/rfc5321.txt) · [Null MX](../../references/smtp/rfc7505.txt) · [SPF](../../references/mail-auth/rfc7208.txt) · [DKIM](../../references/mail-auth/rfc6376.txt), [keys](../../references/mail-auth/rfc8301.txt), [Ed25519](../../references/mail-auth/rfc8463.txt) · [DMARC reports](../../references/mail-auth/rfc9990.txt) · [MTA-STS](../../references/mail-auth/rfc8461.txt) · [TLS-RPT](../../references/mail-auth/rfc8460.txt) · [DANE](../../references/dns/rfc6698.txt), [in practice](../../references/dns/rfc7671.txt), [for SMTP](../../references/mail-auth/rfc7672.txt) · [CAA](../../references/tls/rfc8659.txt) · [SRV](../../references/dns/rfc2782.txt), [mail](../../references/dns/rfc6186.txt), [DAV](../../references/webdav/rfc6764.txt) · [SVCB](../../references/dns/rfc9460.txt), [for resolvers](../../references/dns/rfc9461.txt) · [Autoconfig](../../references/discovery/draft-ietf-mailmaint-autoconfig-07.txt) · [PACC](../../references/discovery/draft-ietf-mailmaint-pacc-05.txt)</small>
