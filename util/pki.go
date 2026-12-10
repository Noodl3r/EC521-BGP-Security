package util

import (
	"bgpsim/lib"
	"bgpsim/pki"
	"fmt"
)

// ── PKI / RPKI Bootstrap ──────────────────────────────────────────────────────

// InitializePKI resets RPKI state. The default network has no trust
// anchor, enrolled ASes, ROAs, or route-origin validation.
func InitializePKI() {
	pki.RPKI = nil
	lib.ROVEnabled = false
	lib.ASPAEnabled = false
	for _, system := range lib.Network {
		system.ROVEnabled = false
		system.ASPAEnabled = false
		system.KeyFP = ""
	}
}

// enrollAS issues a certificate to a and publishes one ROA per owned
// prefix. It is called by EnableROV (menu option 13).
func enrollAS_ROV(store *pki.Store, a *lib.AutonomousSystem) error {
	if a.ROVEnabled {
		LogAdd(fmt.Sprintf("[PKI] AS%d already has ROV enabled"), a.ASN)
		return fmt.Errorf("AS%d already has ROV enabled", a.ASN)
	}
	cert, err := store.Enroll(a.ASN)
	if err != nil {
		return err
	}
	a.KeyFP = cert.Fingerprint()
	LogAdd(fmt.Sprintf("[PKI] AS%d enrolled — certificate %s issued",
		a.ASN, a.KeyFP), 0)
	
	a.ROVEnabled = true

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

// enrollAS issues a certificate to a and publishes one ROA per owned
// prefix. It is called by EnableROV (menu option 13).
func enrollAS_ASPA(store *pki.Store, a *lib.AutonomousSystem) error {
	if a.ASPAEnabled {
		LogAdd(fmt.Sprintf("[PKI] AS%d already has ASPA enabled"), a.ASN)
		return fmt.Errorf("AS%d already has ASPA enabled", a.ASN)
	}
	cert, err := store.Enroll(a.ASN)
	if err != nil {
		return err
	}
	a.KeyFP = cert.Fingerprint()
	LogAdd(fmt.Sprintf("[PKI] AS%d enrolled — certificate %s issued",
		a.ASN, a.KeyFP), 0)	

	a.ASPAEnabled = true

	for _, providerASN := range a.AuthorizedProviders {
		aspa, err := pki.CreateASPA(cert, providerASN)
		if err != nil {
			LogAdd(fmt.Sprintf("[PKI] ASPA signing failed for AS%d -> AS%d: %v", a.ASN, providerASN, err), 2)
			continue
		}
		if err := store.PublishASPA(aspa); err != nil {
			LogAdd(fmt.Sprintf("[PKI] ASPA publish failed for AS%d -> AS%d: %v", a.ASN, providerASN, err), 2)
			continue
		}
		LogAdd(fmt.Sprintf("[PKI] ASPA published: AS%d -> AS%d ",
			a.ASN, providerASN), 4)
	}

	return nil
}

// EnableROV enrolls a single AS in the RPKI and publishes ROAs
// for its prefixes (menu option 13).  Returns false when the AS cannot
// be enrolled (unknown, offline, or already enrolled).
func EnableROV(asn int) bool {
	if asn == 0 {
		ok := false
		for _,asn = range lib.SystemDisplayOrder {
			if asn == 0 {
				continue
			}
			ok = EnableROV(asn) || ok
		}
		return ok
	}
	if FindAS(asn) < 0 || lib.Network[asn].ROVEnabled {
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
	if err := enrollAS_ROV(store, lib.Network[asn]); err != nil {
		LogAdd(fmt.Sprintf("[PKI] enrolment failed for AS%d: %v", asn, err), 2)
		return false
	}
	pki.RPKI = store
	lib.ROVEnabled = true
	revalidateRoutes()
	return true
}

// EnableASPA enrolls a single AS in the RPKI and publishes an ASPA
// for its providers (menu option 14).  Returns false when the AS cannot
// be enrolled (unknown, offline, or already enrolled).
func EnableASPA(asn int) bool {
	if asn == 0 {
		ok := false
		for _,asn = range lib.SystemDisplayOrder {
			if asn == 0 {
				continue
			}
			ok = EnableASPA(asn) || ok
		}
		return ok
	}
	if FindAS(asn) < 0 || lib.Network[asn].ASPAEnabled {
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
	if err := enrollAS_ASPA(store, lib.Network[asn]); err != nil {
		LogAdd(fmt.Sprintf("[PKI] enrolment failed for AS%d: %v", asn, err), 2)
		return false
	}
	pki.RPKI = store
	lib.Network[asn].ASPAEnabled = true
	lib.ASPAEnabled = true
	revalidateRoutes()
	return true
}

func revalidateRoutes() {
	for asn, system := range lib.Network {
		for prefix := range system.RIBTable {
			for i := range system.RIBTable[prefix] {
				route := &system.RIBTable[prefix][i]
				if route.ROAInvalid || route.Src == "LOCAL" {
					continue
				}
				if pki.RPKI.RouteOriginValidation(route.OriginAS, prefix) == pki.Invalid {
					LogAdd(fmt.Sprintf(
						"[PKI] WITHDRAW AS%d route %s (origin AS%d is now INVALID)",
						asn, prefix, route.OriginAS), 1)
					
				} else if pki.RPKI.ASProviderValidation(asn, route.Path) == pki.Invalid{
					LogAdd(fmt.Sprintf(
						"[PKI] WITHDRAW AS%d route: %s (route leak detected)",
						asn, PathToStr(append([]int{asn},route.Path...))), 1)
				} else {
					continue
				}
				route.Valid = false
				route.ROAInvalid = true
			}
		}
		rebuildRoutingTable(system)
	}
}

func rebuildRoutingTable(system *lib.AutonomousSystem) {
	var bestCandidate *lib.Route = nil
	for prefix := range system.RIBTable {
		bestIndex := -1
		for i := range system.RIBTable[prefix] {
			candidate := &system.RIBTable[prefix][i]
			if !candidate.Valid {
				continue
			}
			if bestIndex < 0 ||
				len(candidate.Path) < len(bestCandidate.Path) ||
				(len(candidate.Path) == len(bestCandidate.Path) &&
					candidate.Src == "HIJACK" && bestCandidate.Src != "HIJACK") {
				bestCandidate = candidate
				bestIndex = i
			}
		}
		if bestIndex >= 0 {
			system.RoutingTable[prefix] = bestCandidate
		}
	}
}

func recordRejectedRoute(targetASN int, route lib.Route) {
	target := lib.Network[targetASN]
	if target == nil {
		return
	}
	route.Valid = false
	route.ROAInvalid = true
	route.Path = append([]int(nil), route.Path...)
	for prefix := range target.RIBTable {
		for i := range target.RIBTable[prefix] {
			existing := &target.RIBTable[prefix][i]
			if !existing.Valid && existing.ROAInvalid &&
				existing.Prefix.Representation == route.Prefix.Representation && existing.OriginAS == route.OriginAS {
				*existing = route
				return
			}
		}
	}
	target.RIBTable[route.Prefix.Representation] = append(target.RIBTable[route.Prefix.Representation], route)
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
			"[ROA] INVALID — UPDATE REJECTED  AS%d -> AS%d  %s (origin AS%d not authorized)",
			sourceASN, targetASN, rt.Prefix.Representation, rt.OriginAS), 2)
		return false
	default:
		LogAdd(fmt.Sprintf("[ROA] NOTFOUND  %s (origin AS%d) — no covering ROA, accepting",
			rt.Prefix.Representation, rt.OriginAS), 0)
		return true
	}
}

// ASPAValidate runs Autonomous Systen Provider Validation for an incoming
// UPDATE before it is installed in a RIB.  Returns true if the route
// may be installed.
//
//	Valid    -> accept
//	NotFound -> accept (partial-deployment neutral), logged at INFO
//	Invalid  -> reject, regardless of whether the origin AS is enrolled.
func ASPAValidate(sourceASN, targetASN int, rt *lib.Route) bool {
	if pki.RPKI == nil || !lib.ASPAEnabled {
		return true
	}
	v := pki.RPKI.ASProviderValidation(targetASN,rt.Path)
	switch v {
	case pki.Valid:
		LogAdd(fmt.Sprintf("[ASPA] VALID   AS%d -> AS%d  (origin AS%d)",
			sourceASN, targetASN, rt.OriginAS), 3)
		return true
	case pki.Invalid:
		recordRejectedRoute(targetASN, *rt)
		LogAdd(fmt.Sprintf(
			"[ASPA] INVALID — UPDATE REJECTED  AS%d -> AS%d  (origin AS%d not authorized)",
			sourceASN, targetASN, rt.OriginAS), 2)
		return false
	default:
		LogAdd(fmt.Sprintf("[ASPA] NOTFOUND  %s (origin AS%d) — no covering ROA, accepting",
			rt.Prefix.Representation, rt.OriginAS), 0)
		return true
	}
}
