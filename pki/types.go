/*
 * pki/types.go
 * Core PKI / RPKI domain types: certificates, Route Origin
 * Authorizations (ROAs), and route-validation results.
 *
 * This package models a simplified RPKI (RFC 6480):
 *
 *   - Each AS holds an ECDSA P-256 key pair.
 *   - A trust-anchor CA issues each AS an X.509 certificate that
 *     cryptographically binds the AS Number to its public key.
 *   - An AS publishes ROAs: signed statements of the form
 *     "AS <n> is authorized to originate <prefix> (maxLen <m>)".
 *   - Receiving routers validate every BGP UPDATE against the ROA
 *     trust store before installing it into the RIB (RFC 6811).
 *
 * A fraudulent origin (prefix hijack) cannot produce a valid ROA
 * because it does not possess the private key of the legitimate
 * prefix holder — the signature check fails and the route is dropped.
 */
package pki

import (
	"crypto/ecdsa"
	"crypto/x509"
	"fmt"
	"time"
	"bgpsim/lib"
)

// ── Validation Results ────────────────────────────────────────────────────────

// ValidationResult is the verdict of Route Origin Validation (RFC 6811).
type ValidationResult int

const (
	// NotFound — no ROA covers this prefix; deployment-neutral, accept.
	NotFound ValidationResult = iota
	// Valid — a ROA covers the prefix and authorizes the origin AS.
	Valid
	// Invalid — a ROA covers the prefix but the origin AS is NOT
	// authorized (ASN mismatch or maxLength exceeded).  Drop the route.
	Invalid
)

// String returns the short display label for a ValidationResult.
func (v ValidationResult) String() string {
	switch v {
	case Valid:
		return "VALID"
	case Invalid:
		return "INVALID"
	default:
		return "NOTFOUND"
	}
}

// ── Certificates ──────────────────────────────────────────────────────────────

// Cert bundles a parsed X.509 certificate with the metadata the
// simulation needs (ASN binding and an optional private key).
//
// The private key is populated only on the copy handed to the owning AS;
// the copy stored in the public trust store never contains key material.
type Cert struct {
	X509 *x509.Certificate // parsed certificate
	ASN  int               // AS Number bound into the certificate
	Key  *ecdsa.PrivateKey // private key (nil on trust-store copies)
	Pem  string            // PEM-encoded certificate
}

// Fingerprint returns the first 8 bytes of the certificate's SHA-256
// SubjectKeyId as a short uppercase hex string — a compact identifier
// for display purposes.
func (c *Cert) Fingerprint() string {
	if c.X509 == nil || len(c.X509.SubjectKeyId) == 0 {
		return "--------"
	}
	return fmt.Sprintf("%X", c.X509.SubjectKeyId[:8])
}

// ── Route Origin Authorization ────────────────────────────────────────────────

// ROA is a Route Origin Authorization: a signed declaration that
// AS <ASN> is permitted to originate <Prefix> with prefix lengths up
// to <MaxLen>.  It is the RPKI object that defeats prefix hijacks.
//
// Digest that is signed (SHA-256 over the concatenation):
//
//	ASN | Prefix | MaxLen | ExpiresAt(unix)
//
// Any tampering with any field invalidates the signature.
type ROA struct {
	ASN     int       // authorized origin AS
	Prefix  lib.IPAddress    // CIDR prefix, e.g. "203.0.113.0/24"
	MaxLen  int       // most specific prefix length authorized
	Sig     []byte    // ASN.1 ECDSA signature over the digest
	CertPem string    // PEM certificate of the issuing AS
	Expires time.Time // ROA expiry timestamp
}

// ── Route Origin Authorization ────────────────────────────────────────────────

// ROA is a Route Origin Authorization: a signed declaration that
// AS <ASN> is permitted to originate <Prefix> with prefix lengths up
// to <MaxLen>.  It is the RPKI object that defeats prefix hijacks.
//
// Digest that is signed (SHA-256 over the concatenation):
//
//	ASN | Prefix | MaxLen | ExpiresAt(unix)
//
// Any tampering with any field invalidates the signature.
type ASPA struct {
	ASN     int       // authorized origin AS
	ProviderASN int   // authroized provider AS
	Sig     []byte    // ASN.1 ECDSA signature over the digest
	CertPem string    // PEM certificate of the issuing AS
	Expires time.Time // ASPA expiry timestamp
}
