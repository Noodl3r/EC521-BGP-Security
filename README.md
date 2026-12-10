# EC521-BGP-Security

Group Members : Dylan Sheehan, Kevin Wang

A repo for an EC521 final project about BGP security. This repository includes
an interactive, in-memory BGP topology simulation **with a working RPKI-style
PKI layer and optional BGPSec path-signature simulation**.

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
are transit providers. No AS is RPKI-enrolled by default; use option `13` to
enroll an AS, create the trust anchor, and publish ROAs for its prefixes.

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
    → **reject** the route
  * `NOTFOUND` — no covering ROA → accept (deployment-neutral)

## BGPSec path validation

BGPSec is an independent, default-off control (menu option `11`). Enroll ASes
with option `13` to issue the signing keys and certificates; when BGPSec is
enabled, each enrolled AS signs an UPDATE for its intended peer. The signature
chain binds the prefix, preceding secure-path signatures, signing AS, and
receiving AS. Receivers verify the available chain before accepting the UPDATE.

The simulator models partial deployment: unsigned or incomplete paths remain
acceptable, while any supplied invalid signature or inconsistent AS_PATH is
rejected. For a meaningful path-forgery demonstration, enroll the ASes on the
route, enable BGPSec, and run route advertisement before launching the attack.
The existing ROV check remains independent and continues to validate the route
origin.

### Demo walkthrough

1. Options `5 → 6` — establish sessions and advertise routes with RPKI off.
2. Option `8` — hijack AS5's `203.0.113.0/24` from AS4; without a covering
   ROA, the route is accepted.
3. Option `15` — restore the network, then option `13` — enroll AS5 and
   publish ROAs for its prefixes.
4. Repeat the hijack from AS4. The ROA now makes it `INVALID`, so ROV rejects it.
5. Option `12` — inspect the trust anchor, issued certificates, and ROAs.
6. To demonstrate BGPSec, restore with option `15`, establish and advertise,
   then enroll AS1, AS3, AS5, and AS7 with option `13`. Enable BGPSec with
   option `11`, and run option `6` to sign the existing routes.
7. Use option `10`, attacker AS7, prefix `192.168.1.0/24`. The attack removes
   intermediate ASes from the learned path while preserving origin AS3.
   Without BGPSec the shortened route is accepted; with BGPSec the altered path
   is rejected. Restore and repeat with BGPSec off to compare the outcomes.

### Menu additions

| Option | Action                                             |
|--------|----------------------------------------------------|
| `10`   | Simulate AS_PATH forgery (BGPSec demonstration)    |
| `11`   | Toggle BGPSec enforcement                          |
| `12`   | View RPKI / PKI trust store (CA, certs, ROAs)      |
| `13`   | Enable PKI for an AS (issue cert + ROAs)            |
| `15`   | Restore network                                    |
| `16`   | Exit                                               |

The topology table (option `1`) shows per-AS RPKI enrolment. Routing tables
(option `3`) list ROV- and BGPSec-rejected updates as inactive rows; these
entries are visible for diagnosis but are not used for forwarding.
