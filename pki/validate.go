/*
 * pki/validate.go
 * Route Origin Validation (ROV), following RFC 6811 semantics.
 *
 * For a BGP UPDATE claiming (prefix, originAS):
 *
 *   Valid    — at least one ROA covers the prefix and authorizes originAS
 *   Invalid  — at least one ROA covers the prefix, but NONE authorizes
 *              originAS (wrong ASN, or announced length exceeds maxLength)
 *   NotFound — no ROA covers the prefix at all (neutral — accept)
 *
 * A route is "covered" when a ROA's prefix equals or contains the
 * announced prefix (longest-match style containment, RFC 6811 §2).
 */
package pki

import (
	"fmt"
	"net/netip"
)

// normalizePrefix parses a CIDR string and clears any host bits.
func normalizePrefix(p string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(p)
	if err != nil {
		return netip.Prefix{}, err
	}
	return prefix.Masked(), nil
}

// covers reports whether roaPfx contains (or equals) annPfx.
func covers(roaPfx, annPfx netip.Prefix) bool {
	return roaPfx.Bits() <= annPfx.Bits() && roaPfx.Contains(annPfx.Masked().Addr())
}

// RouteOriginValidation returns the ROV verdict for a claimed
// (originAS, prefix) pair against every ROA in the store.
func (s *Store) RouteOriginValidation(originAS int, prefix string) ValidationResult {
	ann, err := normalizePrefix(prefix)
	if err != nil {
		return NotFound // unparsable prefix: no ROA can cover it
	}

	covered := false
	for _, roa := range s.roas {
		roaPfx, err := normalizePrefix(roa.Prefix.Representation)
		if err != nil {
			continue
		}
		if !covers(roaPfx, ann) {
			continue
		}
		// Announced prefix must not exceed the ROA's authorized maxLength.
		if ann.Bits() > roa.MaxLen {
			covered = true // covered but length-unauthorized
			continue
		}
		covered = true
		if roa.ASN == originAS {
			return Valid // one authorizing ROA is enough
		}
	}

	if covered {
		return Invalid
	}
	return NotFound
}

// RouteOriginValidation returns the ROV verdict for a claimed
// (destinationAS, path) pair against every ROA in the store.
func (s *Store) ASProviderValidation(destinationAS int, path []int) ValidationResult {
	upRampApex := 0
	downRampApex := len(path)
	foundAnyCert := false
	foundCertForPath := false
	path = append([]int{destinationAS}, path...)
	for upRampApex < len(path)-1 {
		if _,ok := s.certs[path[upRampApex]]; !ok {
			upRampApex += 1
			continue
		}

		foundCertForPath = false
		for _, aspa := range s.aspas {
			if aspa.ASN != path[upRampApex] {
				continue
			}
			// An ASPA cert exists for the starting AS of the current hop
			foundAnyCert = true
			if aspa.ProviderASN != path[upRampApex+1] {
				continue
			}
			foundCertForPath = true
			break
		}
		if foundCertForPath {
			upRampApex += 1
			// An ASPA cert exists for the current hop
			continue
		}
		// No aspa cert for the current hop, up ramp apex found
		break
	}
	for upRampApex < downRampApex {
		if _,ok := s.certs[path[downRampApex]]; !ok {
			downRampApex -= 1
			continue
		}

		foundCertForPath = false
		for _, aspa := range s.aspas {
			if aspa.ASN != path[downRampApex] {
				continue
			}
			// An ASPA cert exists for the ending AS of the current hop
			foundAnyCert = true
			if aspa.ProviderASN != path[downRampApex-1] {
				continue
			}
			// An ASPA cert exists for the current hop
			foundCertForPath = true
			break
		}

		if foundCertForPath {
			downRampApex -= 1
			// An ASPA cert exists for the current hop
			continue
		}
		// No aspa cert for the current hop, up ramp apex found
		break
	}

	if downRampApex - upRampApex <= 1 {
		return Valid
	}

	if foundAnyCert {
		return Invalid
	}
	return NotFound
}

// Explain returns a human-readable explanation of the verdict —
// used by the simulator's event log.
func (s *Store) Explain(originAS int, prefix string) string {
	switch s.RouteOriginValidation(originAS, prefix) {
	case Valid:
		return fmt.Sprintf("ROA VALID: AS%d authorized to originate %s", originAS, prefix)
	case Invalid:
		return fmt.Sprintf("ROA INVALID: no ROA authorizes AS%d to originate %s", originAS, prefix)
	default:
		return fmt.Sprintf("ROA NOT FOUND: %s has no covering ROA", prefix)
	}
}
