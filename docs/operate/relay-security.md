# Relay security

> Assume the relay's provider can read its disk and memory. What does each attacker still not get?

| Who | Can | Can't |
| --- | --- | --- |
| **A copy of the disk or backups** | Count each user's aliases by state; with the directory key too, test a guessed address. See sizes, counts and arrival times of spooled messages: to the minute in our records, exactly in the inode ctime, which no process can set (use an encrypted filesystem) | Read a message, header, note or target; tell who a message is for |
| **Root on the running relay** | Read mail as it arrives and which alias it's for; read that day's history; drop, delay or forge; add aliases; serve a web UI that takes an account key at its next unlock | Read mail already spooled, or earlier history; seal to an extra key unnoticed; reach the private site |
| **Another user on either host** | See that `data_dir` exists | Read it: files 0600, directories 0700, whatever the umask |
| **The network, port 25** | Strip STARTTLS from a sender that doesn't insist, which then gets `530`; see that mail flows | Read or alter mail sent with TLS |
| **A forwarding service** | Read what it forwards | Send to `direct` aliases as anyone but itself |

"Can't" assumes the recovery key is offline: it opens every message, target and note. Pinning notices a relay that seals to an extra key, not one that only reads arriving mail. TLS from senders is only as post-quantum as theirs.

## Sign-in

| | | Because |
| --- | --- | --- |
| **REL.30** | Authorization code with PKCE (S256), a `state` and `nonce` per attempt. Each `state` works once, and is bound to the browser by a `__Host-` cookie | A callback URL can't be replayed in another browser |
| **REL.31** | The ID token's signature isn't checked; `iss`, `aud`, `exp` and `nonce` are | It comes straight from the token endpoint over verified TLS with client authentication, which [OIDC Core](../../references/identity/oidc-core.html) §3.1.3.7 allows. No key fetching, rotation or algorithm handling to get wrong |
| **REL.32** | The issuer must be `https` (loopback excepted), checked against system roots; redirects aren't followed | |
| **REL.33** | The browser holds an opaque 256-bit id in an HttpOnly, Secure, `SameSite=Strict`, `__Host-` cookie; the server keeps its SHA-256, and no provider token | |

## Account keys

An age hybrid identity made in the browser. The relay stores its public half and two wrappings, and opens neither:

| Wrapped under | By |
| --- | --- |
| Passphrase | Argon2id (64 MiB, 3 passes, 16-byte salt, parameters stored so they can rise), then XChaCha20-Poly1305 |
| Recovery key | 256 random bits, shown once as Crockford base32, HKDF-SHA256, then XChaCha20-Poly1305 |

| | | Because |
| --- | --- | --- |
| **REL.40** | Both bind the public key as associated data. The open key lives in page memory; a reload locks it | |
| **REL.41** | The public half can't be replaced (`409`); the wrappings can | What was sealed to it would be lost |
| **REL.42** | History is sealed per user under a random key per day and per relay start, itself sealed to the account key, with user and key id as associated data | A disk copy reads none; a live compromise reads that day |
| **REL.43** | Arrival counts wait in memory for an hour | The disk shows at most one record per user per hour |

> [!WARNING]
> A stolen session can't read sealed addresses, but can replace both wrappings and lock the owner out. A compromised relay can serve a script that sends the key away. Account keys protect against a copied disk and a curious operator, not a relay compromised while you keep using it.

## Requests

| | | Because |
| --- | --- | --- |
| **REL.50** | Cookie requests need `Sec-Fetch-Site` `same-origin` or `none`, and any `Origin` must be `public_url`'s. `Origin: null` passes only with `same-origin`: the UI's own sign-out form | Browsers with `SameSite=Strict` send these; no CSRF token to manage. A request with neither header has no cookie to send cross-site |
| **REL.51** | Same-origin Content Security Policy; `X-Frame-Options: DENY` | |
| **REL.52** | Tokens are `hmc_` or `hmm_` and 256 random bits, stored and compared as SHA-256, never with admin rights | Administration needs a signed-in admin or the control socket |
| **REL.53** | Every call names whose aliases it's about. Not yours, or not delegated: `accountNotFound`, whether it exists or not | |
| **REL.54** | Each owner has their own change counter | It would show how busy others are |

## Delegates

- The right is looked up for every call, and again inside each change, so ending it stops a call under way.
- Every change is logged with the delegate's id, and kept in the owner's history once they have an account key.
- Addresses made meanwhile are also sealed to the delegate; that copy goes when the delegation does. What was read can't be taken back.
- Being an admin gives no access. An admin can delegate to themself: logged, shown to the owner, in their history.
- Owners' inboxes stay out of reach, even for an admin acting as a delegate.

## The processes

| | | Because |
| --- | --- | --- |
| **REL.60** | No core dumps, not dumpable, before a key is read | Same-user processes can't attach |
| **REL.61** | Landlock (Linux 5.13+) to the files the config names, needed system files and `data_dir`. A `sandbox` warning says when the kernel can't | |
| **REL.62** | A panic aborts and logs only where | Its message can hold anything |
| **REL.63** | Keys and plaintext are zeroed when dropped or moved | Dependencies' and kernel buffers aren't: run without swap |
| **REL.64** | `data_dir/control.sock`, 0600, is full administration | Only the relay's own user can open it |
| **REL.65** | The relay grants the drain no streams of its own | A stolen drain key gets sealed mail, nothing else |
| **REL.66** | HTTP handlers use kynos, guard argument first | Authorization is read before the body |

---
<small>Standards: [OAuth](../../references/identity/rfc6749.txt) · [PKCE](../../references/identity/rfc7636.txt) · [Argon2](../../references/crypto/rfc9106.txt) · Related: [Threat model](../security/threat-model.md)</small>
