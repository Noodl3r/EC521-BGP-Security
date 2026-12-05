# EC521-BGP-Security

Group Members : Dylan Sheehan, Kevin Wang

A repo for an EC521 final project about BGP security. This repository includes
an interactive, in-memory BGP topology simulation **with a working RPKI-style
PKI layer that cryptographically prevents prefix hijacks**.

## Run

```sh
go run ./main
```

## Test

```sh
go test ./...
```

## Project layout

| Path              | Contents                                                        |
|-------------------|-----------------------------------------------------------------|
| `main/`           | entry point                                                     |
| `main/display/`   | interactive menu and all CLI rendering                          |
| `lib/`            | domain types, global state, colours, constants                  |
| `util/`           | BGP engine (FSM, UPDATE propagation, attacks) + PKI bootstrap   |
| `pki/`            | RPKI library: certificates, ROAs, Route Origin Validation       |

## Simulated topology

AS1 peers with AS2, AS3, and AS5; AS2 peers with AS4 and AS5; AS5 peers with
AS6 (Enterprise C) and AS7 (University); AS6 also peers with AS7. AS1 and AS2
are transit providers. AS3 through AS7 are RPKI-enabled customer networks.

## PKI / RPKI layer (`pki/`)

The `pki` package implements a simplified RPKI (RFC 6480) using only the Go
standard library (`crypto/ecdsa`, `crypto/x509`):

* **Trust anchor CA** — a self-signed ECDSA P-256 root certificate.
* **AS certificates** — the CA issues each enrolled AS an X.509 certificate
  binding its AS Number to its public key (`CN=AS<n>`, SPIFFE URI SAN).
* **ROAs (Route Origin Authorisations)** — an AS signs
  `ASN | Prefix | MaxLen | Expires` with its private key.  Verification
  checks the certificate chain, the **ASN binding** (so a ROA cannot be
  replayed by another AS), expiry, and the signature.
* **Route Origin Validation (RFC 6811)** — every BGP UPDATE is checked
  before RIB installation:
  * `VALID` — a ROA authorises this origin AS for the prefix → accept
  * `INVALID` — a ROA covers the prefix but does not authorise the origin
    → **reject** when the origin AS is PKI-enabled; **accept-but-flag**
    when the origin is legacy (models partial RPKI deployment)
  * `NOTFOUND` — no covering ROA → accept (deployment-neutral)

### Demo walkthrough

1. Options `5 → 6` — establish sessions and advertise routes.  The event
   log (option `4`) shows a ROA verdict for every UPDATE.
2. Option `8` — hijack AS5's `203.0.113.0/24` from **AS4** (PKI-enabled):
   the fraudulent UPDATE is **rejected** at every neighbour.
3. Option `14` (guided demo) — hijack the same prefix from **AS1** (legacy,
   unenrolled): the UPDATE is accepted but flagged `ROA-INVALID` in the
   routing tables (option `3`) — showing why full deployment matters.
4. Option `13` — enroll the legacy ISPs (AS1, AS2) to close the gap.
5. Option `12` — inspect the trust anchor, issued certificates, and ROAs.

### Menu additions

| Option | Action                                             |
|--------|----------------------------------------------------|
| `12`   | View RPKI / PKI trust store (CA, certs, ROAs)      |
| `13`   | Enable PKI for a legacy AS (issue cert + ROAs)     |
| `14`   | Guided secured-hijack demo                         |
| `15`   | Restore network (was `10`)                         |
| `16`   | Exit (was `11`)                                    |

The topology table (option `1`) shows per-AS RPKI enrolment, and the routing
tables (option `3`) mark routes that failed validation.
