package util

import (
	"bgpsim/lib"
	"bgpsim/pki"
	"fmt"
)

// ownerCertificates models private keys held by their AS; the RPKI store keeps public-only copies.
var ownerCertificates map[int]*pki.Cert

// ── PKI / RPKI Bootstrap ──────────────────────────────────────────────────────

// InitializePKI resets RPKI state. The default network has no trust
// anchor, enrolled ASes, ROAs, or route-origin validation.
func InitializePKI() {
	pki.RPKI = nil
	lib.ROVEnabled = false
	lib.BGPSecEnabled = false
	ownerCertificates = make(map[int]*pki.Cert)
	for _, system := range lib.Network {
		system.PKIEnabled = false
		system.KeyFP = ""
	}
}

// enrollAS issues a certificate to a and publishes one ROA per owned
// prefix. It is called by EnablePKI (menu option 13).
func enrollAS(store *pki.Store, a *lib.AutonomousSystem) error {
	cert, err := store.Enroll(a.ASN)
	if err != nil {
		return err
	}
	ownerCertificates[a.ASN] = cert
	a.PKIEnabled = true
	a.KeyFP = cert.Fingerprint()
	LogAdd(fmt.Sprintf("[PKI] AS%d enrolled — certificate %s issued",
		a.ASN, a.KeyFP), 0)
	for _, pfx := range a.Prefixes {
		maxLen := pfx.PrefixLength
		roa, err := pki.CreateROA(cert, pfx.Representation, maxLen)
		if err != nil {
			LogAdd(fmt.Sprintf("[PKI] ROA signing failed for %s: %v", pfx.Representation, err), 2)
			continue
		}
		if err := store.PublishROA(roa); err != nil {
			LogAdd(fmt.Sprintf("[PKI] ROA publish failed for %s: %v", pfx.Representation, err), 2)
			continue
		}
		LogAdd(fmt.Sprintf("[PKI] ROA published: AS%d -> %s (maxLen /%d)",
			a.ASN, pfx.Representation, maxLen), 0)
	}
	return nil
}

// ToggleBGPSec enables or disables BGPSec signing and route validation. Routes
// are marked for advertisement so peers receive updates using the new mode.
func ToggleBGPSec() bool {
	lib.BGPSecEnabled = !lib.BGPSecEnabled
	for _, system := range lib.Network {
		for prefix := range system.BGPTable {
			routes := system.BGPTable[prefix]
			for i := range routes {
				if !routes[i].Valid {
					continue
				}
				routes[i].IsNewRoute = true
				if !lib.BGPSecEnabled {
					routes[i].SecurePath = nil
				}
			}
			system.BGPTable[prefix] = routes
		}
	}
	if lib.BGPSecEnabled {
		LogAdd("[BGPSec] Enforcement enabled; enrolled ASes will sign route updates", 0)
	} else {
		LogAdd("[BGPSec] Enforcement disabled; route updates will be unsigned", 1)
	}
	return lib.BGPSecEnabled
}

// EnablePKI enrolls a single AS in the RPKI and publishes ROAs
// for its prefixes (menu option 13).  Returns false when the AS cannot
// be enrolled (unknown, offline, or already enrolled).
func EnablePKI(asn int) bool {
	if FindAS(asn) < 0 || lib.Network[asn].PKIEnabled {
		return false
	}
	store := pki.RPKI
	if store == nil {
		var err error
		store, err = pki.NewStore()
		if err != nil {
			LogAdd(fmt.Sprintf("[PKI] trust store init failed: %v", err), 2)
			return false
		}
	}
	if err := enrollAS(store, lib.Network[asn]); err != nil {
		LogAdd(fmt.Sprintf("[PKI] enrolment failed for AS%d: %v", asn, err), 2)
		return false
	}
	pki.RPKI = store
	lib.ROVEnabled = true
	revalidateRoutes()
	for _, system := range lib.Network {
		for _, route := range system.RoutingTable {
			route.IsNewRoute = true
		}
	}
	return true
}

func revalidateRoutes() {
	for asn, system := range lib.Network {
		for prefix := range system.BGPTable {
			for i := range system.BGPTable[prefix] {
				route := &system.BGPTable[prefix][i]
				if !route.Valid || route.Src == "LOCAL" ||
					pki.RPKI.RouteOriginValidation(route.OriginAS, prefix) != pki.Invalid {
					continue
				}
				route.Valid = false
				route.ROAInvalid = true
				LogAdd(fmt.Sprintf(
					"[ROA] WITHDRAW AS%d route %s (origin AS%d is now INVALID)",
					asn, prefix, route.OriginAS), 1)
			}
		}
		rebuildRoutingTable(system)
	}
}

func rebuildRoutingTable(system *lib.AutonomousSystem) {
	routingTable := make(map[string]*lib.Route)
	for prefix, routes := range system.BGPTable {
		bestIndex := -1
		for i := range routes {
			candidate := &routes[i]
			if !candidate.Valid {
				continue
			}
			if bestIndex < 0 ||
				len(candidate.Path) < len(routes[bestIndex].Path) ||
				(len(candidate.Path) == len(routes[bestIndex].Path) &&
					isAttackRoute(candidate.Src) && !isAttackRoute(routes[bestIndex].Src)) {
				bestIndex = i
			}
		}
		if bestIndex >= 0 {
			routingTable[prefix] = &routes[bestIndex]
		}
	}
	system.RoutingTable = routingTable
}

func isAttackRoute(source string) bool {
	return source == "HIJACK" || source == "PATH-FORGERY"
}

func recordRejectedRoute(targetASN int, route lib.Route) {
	target := lib.Network[targetASN]
	if target == nil {
		return
	}
	route.Valid = false
	route.ROAInvalid = true
	route.Path = append([]int(nil), route.Path...)
	for prefix := range target.BGPTable {
		for i := range target.BGPTable[prefix] {
			existing := &target.BGPTable[prefix][i]
			if !existing.Valid && existing.ROAInvalid &&
				existing.Prefix.Representation == route.Prefix.Representation && existing.OriginAS == route.OriginAS {
				*existing = route
				return
			}
		}
	}
	target.BGPTable[route.Prefix.Representation] = append(target.BGPTable[route.Prefix.Representation], route)
}

func recordRejectedBGPSecRoute(targetASN int, route lib.Route) {
	target := lib.Network[targetASN]
	if target == nil {
		return
	}
	route.Valid = false
	route.BGPSecInvalid = true
	route.Path = append([]int(nil), route.Path...)
	route.SecurePath = cloneSecurePath(route.SecurePath)
	for prefix := range target.BGPTable {
		for i := range target.BGPTable[prefix] {
			existing := &target.BGPTable[prefix][i]
			if !existing.Valid && existing.BGPSecInvalid &&
				existing.Prefix.Representation == route.Prefix.Representation && existing.OriginAS == route.OriginAS {
				*existing = route
				return
			}
		}
	}
	target.BGPTable[route.Prefix.Representation] = append(target.BGPTable[route.Prefix.Representation], route)
}

func cloneSecurePath(securePath []lib.SecurePathSegment) []lib.SecurePathSegment {
	cloned := make([]lib.SecurePathSegment, len(securePath))
	for i, segment := range securePath {
		cloned[i] = segment
		cloned[i].Signature = append([]byte(nil), segment.Signature...)
	}
	return cloned
}

// ROAValidate runs Route Origin Validation (RFC 6811) for an incoming
// UPDATE before it is installed in a RIB.  Returns true if the route
// may be installed.
//
//	Valid    -> accept
//	NotFound -> accept (partial-deployment neutral), logged at INFO
//	Invalid  -> reject, regardless of whether the origin AS is enrolled.
func ROAValidate(sourceASN, targetASN int, rt *lib.Route) bool {
	if pki.RPKI == nil || !lib.ROVEnabled {
		return true
	}

	v := pki.RPKI.RouteOriginValidation(rt.OriginAS, rt.Prefix.Representation)
	switch v {
	case pki.Valid:
		LogAdd(fmt.Sprintf("[ROA] VALID   AS%d -> AS%d  %s (origin AS%d)",
			sourceASN, targetASN, rt.Prefix.Representation, rt.OriginAS), 3)
		return true
	case pki.Invalid:
		recordRejectedRoute(targetASN, *rt)
		LogAdd(fmt.Sprintf(
			"[ROA] INVALID — UPDATE REJECTED  AS%d -> AS%d  %s (origin AS%d not authorised)",
			sourceASN, targetASN, rt.Prefix.Representation, rt.OriginAS), 2)
		return false
	default:
		LogAdd(fmt.Sprintf("[ROA] NOTFOUND  %s (origin AS%d) — no covering ROA, accepting",
			rt.Prefix.Representation, rt.OriginAS), 0)
		return true
	}
}

// BGPSecValidate verifies any secure-path signatures on an incoming route.
// Unsigned routes remain acceptable for partial-deployment compatibility.
func BGPSecValidate(sourceASN, targetASN int, rt *lib.Route) bool {
	if !lib.BGPSecEnabled {
		return true
	}
	if len(rt.SecurePath) == 0 {
		LogAdd(fmt.Sprintf("[BGPSec] UNSIGNED route accepted (partial deployment): AS%d -> AS%d  %s",
			sourceASN, targetASN, rt.Prefix.Representation), 0)
		return true
	}
	if pki.RPKI == nil {
		rt.BGPSecInvalid = true
		LogAdd(fmt.Sprintf("[BGPSec] INVALID — UPDATE REJECTED  AS%d -> AS%d  %s (no trust store)",
			sourceASN, targetASN, rt.Prefix.Representation), 2)
		recordRejectedBGPSecRoute(targetASN, *rt)
		return false
	}
	if err := pki.RPKI.VerifyBGPsecPath(rt.Prefix.Representation, rt.Path, rt.SecurePath, targetASN); err != nil {
		rt.BGPSecInvalid = true
		recordRejectedBGPSecRoute(targetASN, *rt)
		LogAdd(fmt.Sprintf("[BGPSec] INVALID — UPDATE REJECTED  AS%d -> AS%d  %s: %v",
			sourceASN, targetASN, rt.Prefix.Representation, err), 2)
		return false
	}
	LogAdd(fmt.Sprintf("[BGPSec] VALID   AS%d -> AS%d  %s (%d signature(s))",
		sourceASN, targetASN, rt.Prefix.Representation, len(rt.SecurePath)), 3)
	return true
}
