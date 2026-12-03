/*
 * util/input.go
 * Everything that is not a type definition, a colour code, or a display
 * function lives here.  Sections are clearly delimited:
 */
package util

import (
	"bgpsim/lib"
	"bgpsim/pki"
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

// ── Input / IO ────────────────────────────────────────────────────────────────

// stdinReader is the shared buffered reader for all interactive input.
var stdinReader = bufio.NewReader(os.Stdin)

// ReadInt reads one line from stdin and parses it as an integer.
// Returns a non-nil error when the line cannot be parsed.
func ReadInt() (int, error) {
	line, _ := stdinReader.ReadString('\n')
	return strconv.Atoi(strings.TrimSpace(line))
}

// ReadString reads and returns one trimmed line from stdin.
func ReadString() string {
	line, _ := stdinReader.ReadString('\n')
	return strings.TrimSpace(line)
}

// PauseKey prints a prompt and blocks until the user presses Enter.
func PauseKey() {
	fmt.Print(lib.DIM + "\n  [Press ENTER to continue...]" + lib.RST)
	stdinReader.ReadString('\n') //nolint:errcheck
}

// Clr clears the terminal screen on both Unix and Windows.
func Clr() {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/c", "cls")
	} else {
		cmd = exec.Command("clear")
	}
	cmd.Stdout = os.Stdout
	_ = cmd.Run()
}

// ── Logging ───────────────────────────────────────────────────────────────────

// LogAdd appends a new entry to the global event log.
// When the log exceeds LogCap the oldest entry is silently discarded.
func LogAdd(msg string, level int) {
	if len(lib.EventLog) >= lib.LogCap {
		lib.EventLog = lib.EventLog[1:]
	}
	lib.EventLog = append(lib.EventLog, lib.LogEntry{
		Msg: msg, Level: level, T: lib.Tick,
	})
	lib.Tick++
}

// LogColor returns the ANSI colour code for a given log level.
func LogColor(level int) string {
	switch level {
	case 0:
		return lib.CYN // INFO
	case 1:
		return lib.YLW // WARN
	case 2:
		return lib.RED // ERROR
	case 3:
		return lib.GRN // OK
	case 4:
		return lib.BLU // BGP
	default:
		return lib.WHT
	}
}

// LogLabel returns a fixed-width 5-character label for a given log level.
func LogLabel(level int) string {
	switch level {
	case 0:
		return "INFO "
	case 1:
		return "WARN "
	case 2:
		return "ERROR"
	case 3:
		return " OK  "
	case 4:
		return " BGP "
	default:
		return "  ?  "
	}
}

// ── Formatting ────────────────────────────────────────────────────────────────

// PathToStr converts an integer AS_PATH slice to a human-readable string
// such as "AS1->AS2->AS5".  Returns "(origin)" for an empty path.
func PathToStr(path []int) string {
	if len(path) == 0 {
		return "(origin)"
	}
	parts := make([]string, len(path))
	for i, asn := range path {
		parts[i] = fmt.Sprintf("AS%d", asn)
	}
	return strings.Join(parts, "->")
}

// Hdr prints a centred, ANSI-framed section-header box to stdout.
func Hdr(title string) {
	const w = 68
	tl := len(title)
	lp := (w - 2 - tl) / 2
	rp := w - 2 - tl - lp
	bar := strings.Repeat("-", w-2)
	fmt.Printf(lib.BOLD+lib.CYN+"\n  +%s+\n  |%s%s%s|\n  +%s+\n"+lib.RST+"\n",
		bar,
		strings.Repeat(" ", lp), title, strings.Repeat(" ", rp),
		bar)
}

// StateStr returns a fixed-width 11-character name for a BGP FSM state.
func StateStr(s lib.BGPState) string {
	switch s {
	case lib.Idle:
		return "IDLE       "
	case lib.Connect:
		return "CONNECT    "
	case lib.Active:
		return "ACTIVE     "
	case lib.OpenSent:
		return "OPENSENT   "
	case lib.OpenConfirm:
		return "OPENCONFIRM"
	case lib.Established:
		return "ESTABLISHED"
	default:
		return "UNKNOWN    "
	}
}

// StateColor returns the ANSI colour code associated with a BGP FSM state.
func StateColor(s lib.BGPState) string {
	switch s {
	case lib.Idle:
		return lib.RED
	case lib.Connect, lib.Active:
		return lib.YLW
	case lib.OpenSent, lib.OpenConfirm:
		return lib.MAG
	case lib.Established:
		return lib.GRN
	default:
		return lib.WHT
	}
}

// ── Network Lookup ────────────────────────────────────────────────────────────

// FindAS returns the slice index of the live (Alive=true) AS with the given
// ASN.  Returns -1 if the AS does not exist or is currently offline.
func FindAS(asn int) int {
	if _, ok := lib.Network[asn]; ok {
		if lib.Network[asn].Alive {
			return asn
		}
	}
	return -1
}

// FindPeer returns the index of the peer slot in Network[sourceASN] that represents
// a session to peerASN.  Returns -1 if the peer is not configured.
func FindPeer(sourceASN int, peerASN int) int {
	if _, ok := lib.Network[sourceASN].Peers[peerASN]; ok {
		return peerASN
	}
	return -1
}

// FindRoute returns the index of the first valid route matching prefix pfx in
// Network[ai].Routes.  Returns -1 if no valid route is found.
func FindRoute(asn int, searchPrefix string) int {
	for routeIndex := range lib.Network[asn].Routes {
		if lib.Network[asn].Routes[routeIndex].Prefix == searchPrefix &&
			lib.Network[asn].Routes[routeIndex].Valid {
			return routeIndex
		}
	}
	return -1
}

// InPath returns true if asn appears anywhere in the path slice.
// Used for AS_PATH loop prevention during BGP UPDATE processing.
func InPath(path []int, asn int) bool {
	for _, v := range path {
		if v == asn {
			return true
		}
	}
	return false
}

// ── Network Builder ───────────────────────────────────────────────────────────

// AddPeer appends a new IDLE peer entry to the AS with asn sourceASN.
func AddPeer(sourceASN int, peerASN int, ebgp bool) {
	lib.Network[sourceASN].Peers[peerASN] = &lib.Peer{
		ASN: peerASN, State: lib.Idle, EBGP: ebgp,
	}
}

// AddAutonomousSystem creates a new autonomous system and adds it to lib.Network.
// Additionally, adds local routes for all prefixes.
func AddAutonomousSystem(asn int, name string, description string, rid string, prefixes []string){
	lib.Network[asn] = &lib.AutonomousSystem{
		ASN: asn, Name: name, Desc: description, RID: rid,
		Alive: true, Prefixes: prefixes, Peers: make(map[int]*lib.Peer),
	}
	for prefixIndex := range prefixes {
		AddLocalRoute(asn,prefixes[prefixIndex])
	}
	lib.SystemDisplayOrder = append(lib.SystemDisplayOrder,asn)
}

// AddLocalRoute installs a LOCAL-origin route into Network[ai]'s RIB.
// A LOCAL route has an empty AS_PATH; the AS itself is the origin.
func AddLocalRoute(asn int, prefix string) {
	lib.Network[asn].Routes = append(lib.Network[asn].Routes, lib.Route{
		Prefix:    prefix,
		Path:      []int{},
		NextHop:   asn,
		LocalPref: 100,
		Valid:     true,
		OriginAS:  asn,
		Src:       "LOCAL",
	})
}

// ── Network Init ──────────────────────────────────────────────────────────────

// InitSim resets all global state and rebuilds the 5-AS topology.
// Safe to call multiple times — used by Restore() after attacks.
//
// Topology
// ─────────────────────────────────────────────────────────────
//
//	[AS3 Enterprise-A]
//	       |
//	     eBGP
//	       |
//
// [AS1 TierOne] <─eBGP─> [AS2 Regional] <─eBGP─> [AS4 Enterprise-B]
//
//	  |       \                  |
//	eBGP       \──eBGP──\      eBGP
//	  |                  \       |
//
// [AS5 DataCenter/CDN] <──eBGP──/
func InitSim() {
	lib.Network = make(map[int]*lib.AutonomousSystem)
	lib.SystemDisplayOrder = nil
	lib.EventLog = nil
	lib.Tick = 0

	// ── AS1: Tier-1 ISP ─────────────────────────────────────────────────
	AddAutonomousSystem(1,"AS1-TierOne-ISP","Tier-1 Internet Service Provider",
	"1.1.1.1",[]string{"10.0.0.0/8"})

	// ── AS2: Regional ISP ────────────────────────────────────────────────
	AddAutonomousSystem(2,"AS2-Regional-ISP","Regional Internet Service Provider",
	"2.2.2.2",[]string{"172.16.0.0/16"})

	// ── AS3: Enterprise A ────────────────────────────────────────────────
	AddAutonomousSystem(3,"AS3-Enterprise-A","Enterprise network, customer of AS1",
	"3.3.3.3",[]string{"192.168.1.0/24"})

	// ── AS4: Enterprise B ────────────────────────────────────────────────
	AddAutonomousSystem(4,"AS4-Enterprise-B","Enterprise network, customer of AS2",
	"4.4.4.4",[]string{"192.168.2.0/24"})

	// ── AS5: Data Centre / CDN ───────────────────────────────────────────
	AddAutonomousSystem(5,"AS5-Datacenter-CDN","Content Delivery Network / Data Centre",
	"5.5.5.5",[]string{"203.0.113.0/24", "198.51.100.0/24"})

	// ── eBGP peering pairs (both directions must be registered) ──────────
	AddPeer(1, 2, true)
	AddPeer(2, 1, true) // AS1 <-> AS2
	AddPeer(1, 3, true)
	AddPeer(3, 1, true) // AS1 <-> AS3
	AddPeer(1, 5, true)
	AddPeer(5, 1, true) // AS1 <-> AS5
	AddPeer(2, 4, true)
	AddPeer(4, 2, true) // AS2 <-> AS4
	AddPeer(2, 5, true)
	AddPeer(5, 2, true) // AS2 <-> AS5

	InitializePKI()
}

// ── PKI / RPKI Bootstrap ──────────────────────────────────────────────────────

// InitializePKI builds the RPKI trust store, enrolls the stub networks
// (enterprises + CDN), and publishes a ROA for each of their prefixes.
//
// The transit ISPs (AS1, AS2) are intentionally left LEGACY (unenrolled)
// to model partial RPKI deployment: their routes still propagate because
// Route Origin Validation treats "no covering ROA" as neutral.
func InitializePKI() {
	store, err := pki.NewStore()
	if err != nil {
		LogAdd(fmt.Sprintf("[PKI] trust store init failed: %v", err), 2)
		return
	}
	lib.RPKI = store
	lib.ROVEnabled = true
	LogAdd("[PKI] RPKI trust anchor (CA) initialised", 0)

	for i := range lib.Network {
		a := &lib.Network[i]
		a.ROACache = make(map[string]bool)
		switch a.ASN {
		case 3, 4, 5: // stub ASes enroll; transit ASes stay legacy
			if err := enrollAS(store, a); err != nil {
				LogAdd(fmt.Sprintf("[PKI] enrolment failed for AS%d: %v", a.ASN, err), 2)
			}
		}
	}
}

// enrollAS issues a certificate to a and publishes one ROA per owned
// prefix.  It is used both at boot (InitializePKI) and at runtime
// (EnablePKI, menu option 13).
func enrollAS(store *pki.Store, a *lib.AutonomousSystem) error {
	cert, err := store.Enroll(a.ASN)
	if err != nil {
		return err
	}
	a.PKIEnabled = true
	a.KeyFP = cert.Fingerprint()
	LogAdd(fmt.Sprintf("[PKI] AS%d enrolled — certificate %s issued",
		a.ASN, a.KeyFP), 0)
	for _, pfx := range a.Prefixes {
		maxLen := 32
		if parts := strings.SplitN(pfx, "/", 2); len(parts) == 2 {
			if n, err := strconv.Atoi(parts[1]); err == nil {
				maxLen = n
			}
		}
		roa, err := pki.CreateROA(cert, pfx, maxLen)
		if err != nil {
			LogAdd(fmt.Sprintf("[PKI] ROA signing failed for %s: %v", pfx, err), 2)
			continue
		}
		if err := store.PublishROA(roa); err != nil {
			LogAdd(fmt.Sprintf("[PKI] ROA publish failed for %s: %v", pfx, err), 2)
			continue
		}
		LogAdd(fmt.Sprintf("[PKI] ROA published: AS%d -> %s (maxLen /%d)",
			a.ASN, pfx, maxLen), 0)
	}
	return nil
}

// EnablePKI enrolls a single legacy AS in the RPKI and publishes ROAs
// for its prefixes (menu option 13).  Returns false when the AS cannot
// be enrolled (unknown, offline, or already enrolled).
func EnablePKI(asn int) bool {
	if lib.RPKI == nil {
		return false
	}
	ai := FindAS(asn)
	if ai < 0 || lib.Network[ai].PKIEnabled {
		return false
	}
	if err := enrollAS(lib.RPKI, &lib.Network[ai]); err != nil {
		LogAdd(fmt.Sprintf("[PKI] enrolment failed for AS%d: %v", asn, err), 2)
		return false
	}
	return true
}

// ROAValidate runs Route Origin Validation (RFC 6811) for an incoming
// UPDATE before it is installed in a RIB.  Returns true if the route
// may be installed.
//
//	Valid    -> accept
//	NotFound -> accept (partial-deployment neutral), logged at INFO
//	Invalid  -> REJECT if the origin AS is PKI-enabled (proven fraud);
//	            otherwise accept but flag the route as ROA-invalid, so the
//	            operator UI can show the attack the RPKI would have caught
//	            had the origin been enrolled.
func ROAValidate(fi, ti int, rt *lib.Route) bool {
	if lib.RPKI == nil || !lib.ROVEnabled {
		return true
	}
	v := lib.RPKI.RouteOriginValidation(rt.OriginAS, rt.Prefix)
	switch v {
	case pki.Valid:
		LogAdd(fmt.Sprintf("[ROA] VALID   AS%d -> AS%d  %s (origin AS%d)",
			lib.Network[fi].ASN, lib.Network[ti].ASN, rt.Prefix, rt.OriginAS), 3)
		return true
	case pki.Invalid:
		if oi := FindAS(rt.OriginAS); oi >= 0 && lib.Network[oi].PKIEnabled {
			LogAdd(fmt.Sprintf(
				"[ROA] INVALID — UPDATE REJECTED  AS%d -> AS%d  %s (origin AS%d not authorised)",
				lib.Network[fi].ASN, lib.Network[ti].ASN, rt.Prefix, rt.OriginAS), 2)
			return false
		}
		LogAdd(fmt.Sprintf(
			"[ROA] INVALID (origin AS%d legacy) — accepting %s but flagging ROA-invalid",
			rt.OriginAS, rt.Prefix), 1)
		if lib.Network[ti].ROACache == nil {
			lib.Network[ti].ROACache = make(map[string]bool)
		}
		lib.Network[ti].ROACache[rt.Prefix] = true
		return true
	default:
		LogAdd(fmt.Sprintf("[ROA] NOTFOUND  %s (origin AS%d) — no covering ROA, accepting",
			rt.Prefix, rt.OriginAS), 0)
		return true
	}
}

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
//  3. Best-path selection     — keep existing if strictly shorter AS_PATH
//  4. AS_PATH prepend         — sender prepends its own ASN
//  5. Route Origin Validation — reject UPDATEs failing RPKI ROA checks
//
// Returns true when the UPDATE was accepted (installed in ti's RIB).
func BGPSend(sourceASN int, targetASN int, src lib.Route) bool {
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
	// Rule 3: best-path check
	routeIndex := FindRoute(targetASN, src.Prefix)
	if routeIndex >= 0 && len(lib.Network[targetASN].Routes[routeIndex].Path) < newPathLen {
		return false
	}
	// Rule 4: build updated route with sender's ASN prepended
	newPath := make([]int, newPathLen)
	newPath[0] = sourceASN
	copy(newPath[1:], src.Path)

	srcLabel := "eBGP"
	if !lib.Network[sourceASN].Peers[fp].EBGP {
		srcLabel = "iBGP"
	}
	updated := lib.Route{
		Prefix: src.Prefix, Path: newPath,
		NextHop: sourceASN, LocalPref: 100,
		Valid: true, OriginAS: src.OriginAS, Src: srcLabel,
	}
	if routeIndex < 0 {
		lib.Network[targetASN].Routes = append(lib.Network[targetASN].Routes, updated)

	// Rule 5 (PKI): Route Origin Validation before RIB installation.
	if !ROAValidate(sourceASN, targetASN, &updated) {
		return false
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

	for asn,system := range lib.Network {
		if !system.Alive {
			continue
		}
		snapshot := make([]lib.Route, len(system.Routes))
		copy(snapshot, system.Routes)
		for _, r := range snapshot {
			if !r.Valid || r.Src != "LOCAL" {
				continue
			}
			for peerASN,peer := range system.Peers {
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
		for asn,system := range lib.Network {
			if !system.Alive {
				continue
			}
			snapshot := make([]lib.Route, len(system.Routes))
			copy(snapshot, system.Routes)
			for _, r := range snapshot {
				if !r.Valid {
					continue
				}
				for peerASN,peer := range system.Peers {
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

// ── Packet Routing ────────────────────────────────────────────────────────────

// bestRoute returns the index of the best valid route for dst in Network[ai].
// Selection criteria: highest LOCAL_PREF first, then shortest AS_PATH.
// Returns -1 if no valid route exists.
func bestRoute(asn int, dst string) int {
	best, bestLen, bestLP := -1, 9999, -1
	for r := range lib.Network[asn].Routes {
		rt := &lib.Network[asn].Routes[r]
		if !rt.Valid || rt.Prefix != dst {
			continue
		}
		pLen := len(rt.Path)
		if rt.LocalPref > bestLP ||
			(rt.LocalPref == bestLP && pLen < bestLen) {
			best, bestLen, bestLP = r, pLen, rt.LocalPref
		}
	}
	return best
}

// SendPacket simulates forwarding a packet from sourceASN toward dst.
// Returns a Packet recording the full path taken and the final outcome.
func SendPacket(sourceASN int, dst string) lib.Packet {
	pkt := lib.Packet{SrcASN: sourceASN, Dst: dst}

	ci := FindAS(sourceASN)
	if ci < 0 {
		pkt.Dropped = true
		pkt.Reason = "Source AS not found or offline"
		return pkt
	}
	pkt.Src = lib.Network[ci].RID
	pkt.Hops = append(pkt.Hops, sourceASN)
	LogAdd(fmt.Sprintf("[PKT] New packet  src:AS%d(%s)  dst:%s",
		sourceASN, lib.Network[ci].Name, dst), 0)

	for hop := 0; hop < lib.MaxPath; hop++ {
		// ── Delivery: current AS owns this prefix ─────────────────────────
		for _, pfx := range lib.Network[ci].Prefixes {
			if pfx == dst {
				LogAdd(fmt.Sprintf("[PKT] DELIVERED to AS%d (%s) in %d hop(s)",
					lib.Network[ci].ASN, lib.Network[ci].Name, hop), 3)
				return pkt
			}
		}
		// ── Route lookup ──────────────────────────────────────────────────
		ri := bestRoute(ci, dst)
		if ri < 0 {
			LogAdd(fmt.Sprintf("[PKT] DROPPED at AS%d: no route to %s",
				lib.Network[ci].ASN, dst), 2)
			pkt.Dropped = true
			pkt.Reason = fmt.Sprintf("No route to %s at AS%d", dst, lib.Network[ci].ASN)
			return pkt
		}
		nh := lib.Network[ci].Routes[ri].NextHop
		// ── Next-hop = self: hijack capture or loop ───────────────────────
		if nh == lib.Network[ci].ASN {
			if lib.Network[ci].Routes[ri].Src == "HIJACK" {
				LogAdd(fmt.Sprintf(
					"[PKT] CAPTURED at hijacker AS%d — traffic blackholed!",
					lib.Network[ci].ASN), 2)
				pkt.Reason = fmt.Sprintf(
					"Captured by hijacker AS%d (prefix not legitimately owned)",
					lib.Network[ci].ASN)
			} else {
				LogAdd(fmt.Sprintf(
					"[PKT] DROPPED at AS%d: routing loop (next-hop = self)",
					lib.Network[ci].ASN), 2)
				pkt.Reason = "Routing loop: next-hop equals current AS"
			}
			pkt.Dropped = true
			return pkt
		}
		// ── Forward to next hop ───────────────────────────────────────────
		LogAdd(fmt.Sprintf("[PKT] AS%d --> AS%d  (route-source: %s)",
			lib.Network[ci].ASN, nh, lib.Network[ci].Routes[ri].Src), 0)
		ni := FindAS(nh)
		if ni < 0 {
			LogAdd(fmt.Sprintf("[PKT] DROPPED: AS%d is unreachable / offline", nh), 2)
			pkt.Dropped = true
			pkt.Reason = fmt.Sprintf("AS%d is unreachable or offline", nh)
			return pkt
		}
		pkt.Hops = append(pkt.Hops, nh)
		ci = ni
	}

	pkt.Dropped = true
	pkt.Reason = "TTL exceeded (too many hops)"
	LogAdd("[PKT] DROPPED: TTL exceeded", 2)
	return pkt
}

// ── Attacks ───────────────────────────────────────────────────────────────────

// SimHijack causes atkASN to falsely originate victimPfx and propagate the
// fraudulent BGP UPDATE to all ESTABLISHED peers.
//
// The injected route carries an empty AS_PATH — making the attacker appear
// as the direct origin.  Without RPKI / ROA, neighbours accept it.
//
// Mitigation (implemented): if the victim AS is PKI-enabled its ROAs are
// published in the RPKI trust store, and ROAValidate() in BGPSend rejects
// the fraudulent UPDATE at every receiving router.
func SimHijack(atkASN int, victimPfx string) {
	ai := FindAS(atkASN)
	if ai < 0 {
		LogAdd("[HIJACK] Attacker AS not found or offline", 2)
		return
	}
	fake := lib.Route{
		Prefix: victimPfx, Path: []int{}, NextHop: atkASN,
		LocalPref: 100, Valid: true, OriginAS: atkASN, Src: "HIJACK",
	}
	if ri := FindRoute(ai, victimPfx); ri < 0 {
		lib.Network[ai].Routes = append(lib.Network[ai].Routes, fake)
	} else {
		lib.Network[ai].Routes[ri] = fake
	}

	for peerASN,peer := range lib.Network[ai].Peers {
		if peer.State != lib.Established {
			continue
		}
		j := FindAS(peerASN)
		if j < 0 {
			continue
		}

		if BGPSend(ai, j, fake) {
			LogAdd(fmt.Sprintf("[HIJACK] Fake UPDATE for %-22s ACCEPTED by AS%d — no ROA enforcement",
				victimPfx, peerASN), 2)
		} else {
			LogAdd(fmt.Sprintf("[HIJACK] Fake UPDATE for %-22s REJECTED by AS%d — ROA INVALID",
				victimPfx, peerASN, 3)
		}
	}
	LogAdd("[HIJACK] Done. Use option 3 to inspect routing tables.", 2)
}

// SimBlackhole takes tgtASN offline by sending BGP NOTIFICATION CEASE to all
// peers, withdrawing every route, and marking the AS as unreachable.
func SimBlackhole(tgtASN int) {
	ti := FindAS(tgtASN)
	if ti < 0 {
		LogAdd("[BLACKHOLE] Target AS not found or already offline", 2)
		return
	}

	for peerASN,peer := range lib.Network[ti].Peers {
		if peer.State != lib.Established {
			continue
		}
		j := FindAS(peerASN)
		if j < 0 {
			continue
		}
		q := FindPeer(j, tgtASN)
		LogAdd(fmt.Sprintf("[NOTIFICATION] AS%d --> AS%d  CEASE (session terminated)",
			tgtASN, peerASN), 2)
		peer.State = lib.Idle
		if q >= 0 {
			lib.Network[j].Peers[q].State = lib.Idle
		}
		for r := range lib.Network[j].Routes {
			rt := &lib.Network[j].Routes[r]
			if rt.NextHop == tgtASN && rt.Valid {
				LogAdd(fmt.Sprintf("[WITHDRAW] AS%d removing %-22s (was via AS%d)",
					lib.Network[j].ASN, rt.Prefix, tgtASN), 1)
				rt.Valid = false
			}
		}
	}

	for i := range lib.Network {
		if i == ti {
			continue
		}
		for r := range lib.Network[i].Routes {
			for _, tgtPfx := range lib.Network[ti].Prefixes {
				if lib.Network[i].Routes[r].Prefix == tgtPfx {
					lib.Network[i].Routes[r].Valid = false
				}
			}
		}
	}
	lib.Network[ti].Alive = false
	LogAdd(fmt.Sprintf(
		"[BLACKHOLE] AS%d",
		tgtASN), 2)
}

// Restore reinitialises the simulation and reconverges the network from
// scratch, returning every AS to a fully operational state.
func Restore() {
	LogAdd("=== Restoring network to default state ===", 1)
	InitSim()
	BGPEstablish()
	BGPAdvertise()
}
