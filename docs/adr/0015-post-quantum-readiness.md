# ADR 0015 — Post-Quantum Readiness (ADR-PQC-001)

> Editorial note: this module was approved under the name «Guardia». Since ADR 0016 its current name is «Vigía».

- **Status:** accepted by the owner, 2026-12-09. Phases 1 and 2 implemented in #232. Numbered 0015 because 0014 is the server edition's web set-up (#202).
- **Scope:** Draco Insomnis for WordPress (standalone and bundled in OPNV WP). Draco Server and Draco Agent (ADR 0013) can observe more; see 2.8. No edition is authorised to change TLS.
- **Inputs:** the owner's decision of 2026-12-09: readiness is audit, inventory, compliance, observability and history. Draco does not implement post-quantum algorithms and does not change the host's TLS. Corrected on 2026-12-09 after review: what PHP can and cannot observe (2.2, 2.3, 2.4).
- **Note, 13-dic-2026:** the owner lowered the certificate-expiry threshold from 90 to 14 days (2.3, 2.4, 2.6). Certificates are now short-lived and renewed automatically (Let's Encrypt's last 90 days), so with 90 days every such site would always warn and lose points.

## 1. Context

Draco already watches a site and reports on it, through Guardia, ClamAV, the firewall and the security posture score (ADR 0006). Over the next years operators will ask whether the cryptography they can see is ready for post-quantum migration. The answer is useful only if it is something Draco actually observed.

Two things are out of scope:
- selling «quantum security» with no standard behind it;
- making a WordPress plugin do the work of the web server. On shared hosting (the Hostinger fleet included), PHP cannot read Apache, Nginx, LiteSpeed, HAProxy, Caddy or Traefik configuration, and it must not try.

Post-quantum migration touches two separate things, and this ADR keeps them apart:
- **Key agreement**, negotiated in each TLS handshake: for example the hybrid group X25519MLKEM768. A certificate never carries it.
- **Signatures**, carried in the certificate and its chain: ML-DSA, SLH-DSA, or composite signatures that pair a classical and a post-quantum one.

## 2. Decision

Draco Insomnis will have a capability named **Post-Quantum Readiness**, limited to:

- audit
- inventory
- compliance
- observability
- history

Draco will not implement post-quantum cryptographic algorithms and will not modify the host's TLS configuration.

The score measures **observable readiness**, not absolute security.

### 2.1 What an operator can learn

- which cryptography is observed today
- what readiness the environment shows
- which future risks are visible
- how that state changes over time

### 2.2 Observability rule

If Draco cannot observe a fact reliably, Draco shows **Unknown**.

Forbidden:

- false positives
- optimistic inference
- assuming TLS 1.3
- assuming PQC support
- assuming hybrid groups
- taking a property of PHP's own library as a property of the site's TLS

A missing fact is never stored as a pass, and never as a zero «because it looked clean».

**What the plugin measures.** Draco opens a TLS connection from PHP to the site's own `home_url()` and reads what that connection reports: protocol, cipher and the certificate chain. That is the site's **entry point as seen from the server**. Behind Cloudflare or a hosting CDN it is the CDN, not the origin. The card says which one it measured when it can tell (for example, an issuer or a `Server`/`CF-Ray` answer), and otherwise says «entry point».

**What PHP does not expose.** PHP's stream metadata gives the protocol, the cipher name and its bits. It does not give the key-agreement group. The version of OpenSSL linked into PHP says what PHP could negotiate as a client. It says nothing about the web server, which may use its own library: LiteSpeed on Hostinger is an example.

### 2.3 Phases

**Phase 1: local inventory.** This is the only phase required to call the capability present.

- TLS version observed at the entry point
- presented certificate and chain
- signature algorithm
- key type and length
- expiry
- OpenSSL version linked into PHP, shown as information and never scored
- score (2.4)
- persistent history

It needs no external dependency, no SaaS call and no root. It works on shared hosting, works when part of the data is not observable, and changes no TLS setting. The score is deterministic and documented. Tests cover RSA, ECDSA, expiry and unknown data.

**Phase 2: alerts** on that inventory, still read only:

- RSA 2048
- TLS 1.2 or older
- certificates close to expiry (under 14 days; 90 until 13-dic-2026)

«PQC not observable» is **not** an alert: on shared hosting it would show on every site for something the owner cannot change. It is a line on the card.

**Phase 3: post-quantum key agreement, passive.**

- Groups such as X25519MLKEM768, ECDHE + ML-KEM, and later equivalents.
- The only results are **Observed**, **Not observed** or **Unknown**. Never «enabled by Draco» or «disabled by Draco».
- From the WordPress plugin this is **Unknown** while PHP does not expose the negotiated group (2.2). The phase is implemented in the plugin only when PHP, or a library it ships with, reports the group. Until then the observation belongs to the editions in 2.8.

**Phase 4: post-quantum signatures in the certificate chain**, presence only:

- ML-DSA
- SLH-DSA (SPHINCS+)
- composite classical + post-quantum signatures, when their identifiers are standardised

Draco recognises their identifiers (OIDs) with `openssl_x509_parse`. It does not verify those signatures with its own implementation.

### 2.4 Score

| Check | Points |
|---|---|
| TLS 1.3 observed at the entry point | 25 |
| Strong key in the presented certificate (ECDSA, or RSA ≥ 3072) | 25 |
| Certificate validity | 20 |
| Post-quantum key agreement observed (Phase 3) | 15 |
| Post-quantum or composite signature in the chain (Phase 4) | 15 |
| **Total** | **100** |

Rules:
- **TLS row.** Only an observed TLS 1.3 takes the 25 points. TLS 1.2, anything older, or TLS not observed scores 0. TLS 1.2 is also a Phase 2 alert.
- **Key row.** RSA 2048 does not take the strong-key points; it is a Phase 2 alert.
- **Validity row.** 20 when the certificate is observed, currently valid, and expires in 14 days or more. Under 14 days the row is 10 and the card warns (90 days until 13-dic-2026: see the note at the top). Expired, or expiry not observed, is 0.
- **Rows that cannot be observed.** A row Draco cannot observe is **left out of the total**, not counted as 0. The card shows the score over what could be observed, for example «58 / 70 observable», and lists the rows left out as Unknown. Two sites can then be compared fairly, and the number never claims a check that did not happen.
- **What the plugin can reach today.** From WordPress the reachable total is 70 (TLS, key, validity). The Phase 3 row is Unknown (2.2). The Phase 4 row becomes observable as soon as Phase 4 ships, because certificates are readable from PHP.
- **OpenSSL linked into PHP** is shown under «Environment» and scores nothing (2.2).
- **Not in the security posture score.** This score does not feed the security posture score (ADR 0006). Adding it there would lower every site's posture for things its owner usually cannot change. A later ADR may revisit this when post-quantum key agreement is common at CDNs and hosts.

### 2.5 Persistence

WordPress option `draco_pqc_history`:

```php
[
    ['date' => '2026-12-09', 'score' => 58, 'observable' => 70],
]
```

- one point per day
- 730 records maximum
- FIFO past that limit

`observable` is stored with each point, so a jump caused by a row becoming observable is not read as a change in the site.

### 2.6 Card

Same pattern as the read-only cards in Integrity (ADR 0012): no switch that blocks or rewrites TLS.

```text
Quantum Readiness
Score: 35 / 70 observable
Measured at: entry point (Cloudflare)
TLS          TLS 1.3
Key          RSA 2048
Validity     expires in 12 days
ML-KEM       Unknown (not visible from PHP)
ML-DSA       Not observed
Environment: PHP's OpenSSL 3.5.5 (client side, not scored)
Warnings:
  Certificate expires in 12 days
  RSA 2048 detected
History:
  2026-12-01  45 / 70
  2026-12-05  45 / 70
  2026-12-09  35 / 70
```

The copy says «readiness», «observed», «not observed» and «unknown». It never says «quantum encryption».

### 2.7 Permanent exclusions

These are not part of the product:

- QKD (quantum key distribution)
- quantum hardware
- «quantum encryption»
- certificate issuance
- PKI management
- cryptographic negotiation
- modifying Apache, Nginx, LiteSpeed, HAProxy, Caddy or Traefik

Scanning those proxies is not a promise of the WordPress plugin.

### 2.8 Where the full observation belongs

Draco Server (`server/`) and Draco Agent (ADR 0013) run with root on hosts Draco controls. Through their own handshake they can see the negotiated group (Phase 3), and they can read the TLS configuration of the web server. A later ADR may extend this capability to them, under the same exclusions: observe, never change.

### 2.9 Roadmap order

Post-Quantum Readiness stays sixth. It does not move ahead of:

1. ClamAV / antimalware
2. integrity: Guardia, named Vigía from ADR 0016 on
3. software inventory
4. CVE and vulnerabilities
5. telemetry and health
6. Post-Quantum Readiness

## 3. Consequences

- Phase 1 can ship as a card and an option. It adds no crypto library.
- A host that hides the certificate or the TLS version shows Unknown on those rows. The score then covers fewer observable points, and the card says why.
- On the plugin, the reachable total is 70 until PHP exposes the key-agreement group; 85 once Phase 4 ships.
- The name of the integrity module is decided in ADR 0016, not here.
