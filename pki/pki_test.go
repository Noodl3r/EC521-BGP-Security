/*
 * pki/pki_test.go
 * Round-trip tests: enroll an AS, sign a ROA, verify it, then prove
 * that a forged/hijacked announcement fails validation.
 */
package pki

import (
	"bgpsim/util"
	"strings"
	"testing"
)

// TestEnrollAndROA covers the happy path: enrolment, certificate
// issuance, ROA signing, publication, and a VALID route verdict.
func TestEnrollAndROA(t *testing.T) {
	st, err := NewStore()
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	cert, err := st.Enroll(5)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if !st.Enrolled(5) {
		t.Fatal("AS5 should be enrolled")
	}
	if got := cert.Fingerprint(); len(got) != 16 {
		t.Fatalf("fingerprint = %q, want 16 hex chars", got)
	}

	roa, err := CreateROA(cert, "203.0.113.0/24", 24)
	if err != nil {
		t.Fatalf("CreateROA: %v", err)
	}
	if err := st.PublishROA(roa); err != nil {
		t.Fatalf("PublishROA: %v", err)
	}

	if v := st.RouteOriginValidation(5, "203.0.113.0/24"); v != Valid {
		t.Fatalf("legitimate origin = %s, want VALID", v)
	}
}

// TestHijackRejected proves a forged origin for a ROA-protected
// prefix is INVALID — the core anti-hijack guarantee.
func TestHijackRejected(t *testing.T) {
	st, _ := NewStore()
	victim, _ := st.Enroll(5)
	attacker, _ := st.Enroll(4)

	roa, _ := CreateROA(victim, "203.0.113.0/24", 24)
	if err := st.PublishROA(roa); err != nil {
		t.Fatalf("PublishROA: %v", err)
	}

	// Attacker falsely originates the victim's prefix.
	if v := st.RouteOriginValidation(4, "203.0.113.0/24"); v != Invalid {
		t.Fatalf("hijack verdict = %s, want INVALID", v)
	}

	// Attacker cannot mint a ROA for the victim's ASN: its certificate
	// names AS4, so the ASN-binding check must fail.
	forged, err := CreateROA(attacker, "203.0.113.0/24", 24)
	if err != nil {
		t.Fatalf("CreateROA: %v", err)
	}
	forged.ASN = 5 // lie: claim to be the victim
	if err := st.PublishROA(forged); err == nil ||
		!strings.Contains(err.Error(), "does not match") {
		t.Fatalf("forged ROA publish err = %v, want ASN mismatch", err)
	}
}

// TestTamperedROA proves any modification of a signed ROA breaks the
// signature and is rejected by the store.
func TestTamperedROA(t *testing.T) {
	st, _ := NewStore()
	cert, _ := st.Enroll(3)
	roa, _ := CreateROA(cert, "192.168.1.0/24", 24)

	roa.Prefix = "192.168.2.0/24" // tamper after signing while keeping valid ROA bounds
	if err := st.PublishROA(roa); err == nil ||
		!strings.Contains(err.Error(), "signature") {
		t.Fatalf("tampered ROA publish err = %v, want signature failure", err)
	}
}

// TestNotFound confirms prefixes with no ROA are deployment-neutral.
func TestNotFound(t *testing.T) {
	st, _ := NewStore()
	if v := st.RouteOriginValidation(1, "10.0.0.0/8"); v != NotFound {
		t.Fatalf("unprotected prefix = %s, want NOTFOUND", v)
	}
}

// TestMaxLen checks the RFC 6811 maxLength rule: a more-specific
// announcement beyond the authorised length is INVALID.
func TestMaxLen(t *testing.T) {
	st, _ := NewStore()
	cert, _ := st.Enroll(5)
	roa, _ := CreateROA(cert, "203.0.113.0/24", 24) // /24 only, maxLen 24
	if err := st.PublishROA(roa); err != nil {
		t.Fatalf("PublishROA: %v", err)
	}
	if v := st.RouteOriginValidation(5, "203.0.113.128/25"); v != Invalid {
		t.Fatalf("over-long sub-prefix = %s, want INVALID", v)
	}
}

func TestROACanonicalizationAndBounds(t *testing.T) {
	st, err := NewStore()
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cert, err := st.Enroll(5)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	roa, err := CreateROA(cert, "192.168.1.42/24", 24)
	if err != nil {
		t.Fatalf("CreateROA: %v", err)
	}
	if roa.Prefix != "192.168.1.0/24" {
		t.Fatalf("canonical ROA prefix = %q, want 192.168.1.0/24", roa.Prefix)
	}
	if err := st.PublishROA(roa); err != nil {
		t.Fatalf("PublishROA: %v", err)
	}
	if got := st.RouteOriginValidation(5, "192.168.1.99/24"); got != Valid {
		t.Fatalf("canonical route verdict = %s, want VALID", got)
	}
	for _, maxLen := range []int{23, 33} {
		if _, err := CreateROA(cert, "192.168.1.0/24", maxLen); err == nil {
			t.Errorf("CreateROA maxLen %d succeeded, want invalid bounds error", maxLen)
		}
	}
	if _, err := CreateROA(cert, "not-a-prefix", 24); err == nil {
		t.Fatal("CreateROA accepted malformed prefix")
	}
}

func TestPublishedROAIsImmutableToCallers(t *testing.T) {
	st, err := NewStore()
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cert, err := st.Enroll(5)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	roa, err := CreateROA(cert, "192.168.1.0/24", 24)
	if err != nil {
		t.Fatalf("CreateROA: %v", err)
	}
	if err := st.PublishROA(roa); err != nil {
		t.Fatalf("PublishROA: %v", err)
	}

	roa.Prefix = "192.168.2.0/24"
	roa.Sig[0] ^= 0xff
	published := st.ROAs()[0]
	published.Prefix = "192.168.3.0/24"
	published.Sig[0] ^= 0xff

	if got := st.RouteOriginValidation(5, "192.168.1.0/24"); got != Valid {
		t.Fatalf("published ROA changed after caller mutation: got %s, want VALID", got)
	}
}
