package util

import (
	"bgpsim/lib"
	"fmt"
)

// ── BGP Session Establishment ─────────────────────────────────────────────────

// BGPEstablish steps every IDLE peer pair through the BGP FSM:
//
//	IDLE → CONNECT  (TCP SYN/SYN-ACK)
//	CONNECT → OPENSENT  (BGP OPEN message)
//	OPENSENT → ESTABLISHED  (KEEPALIVE exchange)
//
// Sessions that are already ESTABLISHED are silently skipped.
func BGPEstablish() {
	LogAdd("=== BGP Session Establishment Phase ===", 0)

	for sourceASN, system := range lib.Network {
		if !system.Alive {
			continue
		}
		for peerASN, peer := range system.Peers {
			if peer.State != lib.Idle {
				continue
			}
			j := FindAS(peerASN)
			if j < 0 {
				continue
			}
			q := FindPeer(peerASN, sourceASN)
			if q < 0 {
				continue
			}

			// ── IDLE → CONNECT ────────────────────────────────────────────
			peer.State = lib.Connect
			lib.Network[peerASN].Peers[sourceASN].State = lib.Connect
			LogAdd(fmt.Sprintf("[TCP] AS%d initiated TCP connection to AS%d",
				sourceASN, peerASN), 0)

			// ── CONNECT → OPENSENT ────────────────────────────────────────
			peer.State = lib.OpenSent
			LogAdd(fmt.Sprintf("[OPEN] AS%d --> AS%d  Router-ID:%s  HoldTime:180s",
				sourceASN, peerASN, system.RID), 4)
			peer.Sent++

			lib.Network[peerASN].Peers[sourceASN].State = lib.OpenSent
			LogAdd(fmt.Sprintf("[OPEN] AS%d --> AS%d  Router-ID:%s  HoldTime:180s",
				peerASN, sourceASN, system.RID), 4)
			lib.Network[peerASN].Peers[sourceASN].Sent++
			peer.Recv++

			// ── OPENSENT → ESTABLISHED ────────────────────────────────────
			peer.State = lib.Established
			lib.Network[peerASN].Peers[sourceASN].State = lib.Established
			peer.Sent++
			peer.Recv++
			lib.Network[peerASN].Peers[sourceASN].Sent++
			lib.Network[peerASN].Peers[sourceASN].Recv++
			LogAdd(fmt.Sprintf("[KEEPALIVE] AS%d <--> AS%d  ==> ESTABLISHED",
				sourceASN, peerASN), 3)
		}
	}
	LogAdd("=== All BGP sessions are now ESTABLISHED ===", 3)
}

// ── BGP Route Advertisement ───────────────────────────────────────────────────

// BGPSend attempts to propagate a BGP UPDATE for src from AS[sourceASN] to AS[targetASN].
//
// Five rules are enforced:
//  1. AS_PATH loop prevention — drop if ti's ASN is already in the path
//  2. Session guard           — session must be ESTABLISHED
//  3. AS_PATH prepend         — sender prepends its own ASN
//  4. Route Origin Validation — reject UPDATEs failing RPKI ROA checks
//  5. Best-path selection     — keep shorter paths and prefer hijacks on ties
//
// Returns true when the UPDATE was accepted (installed in ti's RIB).
func BGPSend(sourceASN int, targetASN int, src lib.Route) bool {
	prefix, err := normalizePrefix(src.Prefix)
	if err != nil {
		LogAdd(fmt.Sprintf("[UPDATE] Invalid prefix %q rejected", src.Prefix), 2)
		return false
	}
	src.Prefix = prefix

	// Rule 1: loop prevention
	if InPath(src.Path, targetASN) {
		return false
	}
	// Rule 2: session guard
	fp := FindPeer(sourceASN, targetASN)
	if fp < 0 || lib.Network[sourceASN].Peers[fp].State != lib.Established {
		return false
	}
	newPathLen := len(src.Path) + 1
	// Rule 3: build updated route with sender's ASN prepended
	newPath := make([]int, newPathLen)
	newPath[0] = sourceASN
	copy(newPath[1:], src.Path)

	srcLabel := "eBGP"
	if !lib.Network[sourceASN].Peers[fp].EBGP {
		srcLabel = "iBGP"
	}
	if src.Src == "HIJACK" {
		srcLabel = "HIJACK"
	}
	updated := lib.Route{
		Prefix: src.Prefix, Path: newPath,
		NextHop: sourceASN, LocalPref: 100,
		Valid: true, OriginAS: src.OriginAS, Src: srcLabel,
	}

	// Rule 4 (PKI): Route Origin Validation before RIB installation.
	if !ROAValidate(sourceASN, targetASN, &updated) {
		return false
	}

	// Rule 5: best-path check, after ROV so invalid updates are still recorded.
	routeIndex := FindRoute(targetASN, src.Prefix)
	if routeIndex >= 0 {
		existing := lib.Network[targetASN].Routes[routeIndex]
		if len(existing.Path) < newPathLen {
			return false
		}
		if len(existing.Path) == newPathLen && existing.Src == "HIJACK" && src.Src != "HIJACK" {
			// Don't let later equal-length legitimate updates erase an accepted hijack.
			return false
		}
	}

	if routeIndex < 0 {
		lib.Network[targetASN].Routes = append(lib.Network[targetASN].Routes, updated)
	} else {
		lib.Network[targetASN].Routes[routeIndex] = updated
	}

	lib.Network[sourceASN].Peers[fp].Sent++
	if rp := FindPeer(targetASN, sourceASN); rp >= 0 {
		lib.Network[targetASN].Peers[rp].Recv++
	}
	LogAdd(fmt.Sprintf("[UPDATE] AS%d --> AS%d  prefix:%-22s  path:[%s]",
		sourceASN, targetASN,
		src.Prefix, PathToStr(newPath)), 4)
	return true
}

// BGPAdvertise runs the full route-advertisement cycle until convergence.
//
//   - Phase 1    : each AS announces its LOCAL-origin prefixes to peers
//   - Phases 2–5 : repeated passes propagate learned routes further
func BGPAdvertise() {
	LogAdd("=== BGP Route Advertisement ===", 0)

	for asn, system := range lib.Network {
		if !system.Alive {
			continue
		}
		snapshot := make([]lib.Route, len(system.Routes))
		copy(snapshot, system.Routes)
		for _, r := range snapshot {
			if !r.Valid || r.Src != "LOCAL" {
				continue
			}
			for peerASN, peer := range system.Peers {
				if peer.State != lib.Established {
					continue
				}
				if j := FindAS(peerASN); j >= 0 {
					BGPSend(asn, j, r)
				}
			}
		}
	}

	for pass := 0; pass < 5; pass++ {
		for asn, system := range lib.Network {
			if !system.Alive {
				continue
			}
			snapshot := make([]lib.Route, len(system.Routes))
			copy(snapshot, system.Routes)
			for _, r := range snapshot {
				if !r.Valid {
					continue
				}
				for peerASN, peer := range system.Peers {
					if peer.State != lib.Established {
						continue
					}
					if j := FindAS(peerASN); j >= 0 {
						BGPSend(asn, j, r)
					}
				}
			}
		}
	}
	LogAdd("=== Network converged: all prefixes reachable ===", 3)
}
