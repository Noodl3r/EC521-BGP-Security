/*
 * main/display/menu.go
 * All CLI visualisation functions, the interactive menu, per-option
 * action handlers, main run loop.
 */
package display

import (
	"bgpsim/lib"
	"bgpsim/util"
	"fmt"
	"strings"
)

// ── ShowTopology ──────────────────────────────────────────────────────────────

// ShowTopology prints the ASCII network diagram and the AS summary table.
func ShowTopology() {
	util.Hdr("NETWORK TOPOLOGY")
	fmt.Printf(lib.BOLD + "  Topology Diagram:\n\n" + lib.RST)
	fmt.Printf(
		"           " + lib.GRN + "[AS3 Enterprise-A]\n" + lib.RST +
			"                  |\n" +
			"                  | eBGP\n" +
			"                  |\n" +
			lib.CYN + "  [AS1 TierOne ISP]" + lib.RST +
			"  <----eBGP---->  " +
			lib.CYN + "[AS2 Regional ISP]" + lib.RST +
			"  <----eBGP---->  " +
			lib.GRN + "[AS4 Enterprise-B]\n" + lib.RST +
			"        |        \\\n" +
			"      eBGP         \\----eBGP----\\         eBGP (via AS2)\n" +
			"        |                        \\            |\n" +
			lib.YLW + "  [AS5 DataCenter/CDN]" + lib.RST +
			"  <-----------eBGP-----------/\n\n")

	fmt.Printf(lib.BOLD + "  AS Summary Table:\n\n" + lib.RST)
	fmt.Printf(lib.CYN +
		"  +--------+--------------------+------------+----------------------------+------+\n" +
		"  |  ASN   | Name               | Router-ID  | Owned Prefixes             | PKI  |\n" +
		"  +--------+--------------------+------------+----------------------------+------+\n" + lib.RST)

	for _,asn := range lib.SystemDisplayOrder {
		statusColor := lib.GRN
		if !lib.Network[asn].Alive {
			statusColor = lib.RED
		}

		firstPfx := ""
		if len(lib.Network[asn].Prefixes) > 0 {
			firstPfx = lib.Network[asn].Prefixes[0]
		}

		pkiCell := lib.DIM + "  --" + lib.RST
		if lib.Network[i].PKIEnabled {
			pkiCell = lib.GRN + "RPKI" + lib.RST
		}
		fmt.Printf(lib.CYN+"  | "+lib.RST+"%sAS%-4d%s"+lib.CYN+" | "+lib.RST+
			"%-18s"+lib.CYN+" | "+lib.RST+"%-10s"+lib.CYN+" | "+lib.RST+
			"%-26s"+lib.CYN+" | "+lib.RST+"%s"+lib.CYN+" |\n"+lib.RST,
			statusColor, asn, lib.RST,
			lib.Network[asn].Name, lib.Network[asn].RID, firstPfx, pkiCell)
		for p := 1; p < len(lib.Network[asn].Prefixes); p++ {
			fmt.Printf(lib.CYN+
				"  |        |                    |            | "+lib.RST+
				"%-26s"+lib.CYN+" |      |\n"+lib.RST, lib.Network[asn].Prefixes[p])
		}
		if !lib.Network[asn].Alive {
			fmt.Printf(lib.CYN +
				"  |        |                    |            | " + lib.RED +
				"** OFFLINE / BLACKHOLED ** " + lib.RST + lib.CYN + "|      |\n" + lib.RST)
		}
	}
	fmt.Printf(lib.CYN +
		"  +--------+--------------------+------------+----------------------------+------+\n" + lib.RST)
}

// ── ShowSessions ──────────────────────────────────────────────────────────────

// ShowSessions prints the BGP session status for every peer relationship.
func ShowSessions() {
	util.Hdr("BGP SESSION STATUS")
	fmt.Printf(lib.CYN +
		"  +--------------------+--------------------+---------+" +
		"---------------+------+------+\n" +
		"  | Local AS           | Peer AS            | Type    |" +
		" State         | Sent | Recv |\n" +
		"  +--------------------+--------------------+---------+" +
		"---------------+------+------+\n" + lib.RST)
	for _,asn := range lib.SystemDisplayOrder {
		for _,peerASN := range lib.SystemDisplayOrder {
			peer,ok := lib.Network[asn].Peers[peerASN]
			if !ok {
				continue
			}
			peerName := "Unknown"
			if j := util.FindAS(peerASN); j >= 0 {
				peerName = lib.Network[j].Name
			}
			typeStr := "iBGP"
			if peer.EBGP {
				typeStr = "eBGP"
			}
			fmt.Printf(lib.CYN+"  | "+lib.RST+"%-18s"+lib.CYN+" | "+lib.RST+
				"%-18s"+lib.CYN+" | "+lib.RST+"%-7s"+lib.CYN+" | "+lib.RST,
				lib.Network[asn].Name, peerName, typeStr)
			fmt.Printf("%s%-13s%s"+lib.CYN+" | "+lib.RST+"%-4d"+lib.CYN+
				" | "+lib.RST+"%-4d"+lib.CYN+" |\n"+lib.RST,
				util.StateColor(peer.State), util.StateStr(peer.State), lib.RST,
				peer.Sent, peer.Recv)
		}
	}
	fmt.Printf(lib.CYN +
		"  +--------------------+--------------------+---------+" +
		"---------------+------+------+\n" + lib.RST)
	fmt.Printf("\n  " + lib.BOLD + "State colours: " + lib.RST +
		lib.RED + "IDLE " + lib.RST + "| " + lib.YLW + "CONNECT/ACTIVE " + lib.RST +
		"| " + lib.MAG + "OPENSENT/OPENCONFIRM " + lib.RST +
		"| " + lib.GRN + "ESTABLISHED\n" + lib.RST)
}

// ── ShowRoutes ────────────────────────────────────────────────────────────────

// ShowRoutes prints the full BGP RIB (Routing Information Base) for every AS.
func ShowRoutes() {
	util.Hdr("BGP ROUTING TABLES")

	for _,asn := range lib.SystemDisplayOrder {
		aliveColor := lib.GRN
		if !lib.Network[asn].Alive {
			aliveColor = lib.RED
		}
		fmt.Printf("\n  "+lib.BOLD+"%s[AS%d] %s%s\n"+lib.RST,
			aliveColor, asn, lib.Network[asn].Name, lib.RST)
		if !lib.Network[asn].Alive {
			fmt.Printf(lib.RED +
				"    ** OFFLINE: blackholed / unreachable **\n" + lib.RST)
			continue
		}
		fmt.Printf(lib.CYN +
			"  +---------------------+------------------------------+" +
			"--------+-------+\n" +
			"  | Prefix              | AS Path                      |" +
			" Source | LPref |\n" +
			"  +---------------------+------------------------------+" +
			"--------+-------+\n" + lib.RST)

		shown := 0
		for r := range lib.Network[asn].Routes {
			rt := &lib.Network[asn].Routes[r]
			if !rt.Valid {
				continue
			}
			shown++
			srcColor := lib.CYN
			switch rt.Src {
			case "LOCAL":
				srcColor = lib.GRN
			case "HIJACK":
				srcColor = lib.RED
			}
			mark := ""
			if lib.Network[i].ROACache[rt.Prefix] {
				mark = lib.MAG + " ROA-INVALID" + lib.RST
			}
			fmt.Printf(lib.CYN+"  | "+lib.RST+"%-19s"+lib.CYN+" | "+lib.RST+
				"%-28s"+lib.CYN+" | %s%-6s%s"+lib.CYN+" | "+lib.RST+
				"%-5d"+lib.CYN+" |"+lib.RST+"%s\n",
				rt.Prefix, util.PathToStr(rt.Path),
				srcColor, rt.Src, lib.RST, rt.LocalPref, mark)
		}
		if shown == 0 {
			fmt.Printf("  |  (no routes — run BGP advertisement first)" +
				"                              |\n")
		}
		fmt.Printf(lib.CYN +
			"  +---------------------+------------------------------+" +
			"--------+-------+\n" + lib.RST)
	}
	fmt.Printf(lib.DIM + "\n  Source: " + lib.RST +
		lib.GRN + "LOCAL" + lib.RST + " = owned  |  " +
		lib.CYN + "eBGP" + lib.RST + " = learned externally  |  " +
		lib.RED + "HIJACK" + lib.RST + " = fraudulent announcement  |  " +
		lib.MAG + "ROA-INVALID" + lib.RST + " = failed RPKI validation (legacy origin)\n" + lib.RST)
}

// ── ShowLogs ──────────────────────────────────────────────────────────────────

// ShowLogs prints the most recent 40 entries from the simulation event log.
func ShowLogs() {
	util.Hdr("SIMULATION EVENT LOG")
	start := 0
	if len(lib.EventLog) > 40 {
		start = len(lib.EventLog) - 40
	}
	for logIndex := start; logIndex < len(lib.EventLog); logIndex++ {
		e := &lib.EventLog[logIndex]
		fmt.Printf("  %s[T%03d][%s]%s %s\n",
			util.LogColor(e.Level), e.T,
			util.LogLabel(e.Level), lib.RST, e.Msg)
	}
	fmt.Printf(lib.DIM+
		"\n  Showing %d of %d events  |  Levels: "+lib.RST+
		lib.CYN+"INFO "+lib.RST+
		lib.YLW+"WARN "+lib.RST+
		lib.RED+"ERROR "+lib.RST+
		lib.GRN+"OK "+lib.RST+
		lib.BLU+"BGP\n"+lib.RST,
		len(lib.EventLog)-start, len(lib.EventLog))
}

// ── ShowPKI ───────────────────────────────────────────────────────────────────

// ShowPKI prints the RPKI trust store: the CA, enrolled AS certificates,
// and the published ROA repository.
func ShowPKI() {
	util.Hdr("RPKI / PKI TRUST STORE")
	if lib.RPKI == nil {
		fmt.Printf(lib.RED + "  RPKI trust store not initialised.\n" + lib.RST)
		return
	}

	fmt.Printf(lib.BOLD + "  Trust Anchor:\n\n" + lib.RST)
	fmt.Printf("    CA : "+lib.CYN+"%s"+lib.RST+"\n", lib.RPKI.CA.Subject.CommonName)
	fmt.Printf("    ROV enforcement: ")
	if lib.ROVEnabled {
		fmt.Printf(lib.GRN + "ON" + lib.RST + "\n\n")
	} else {
		fmt.Printf(lib.RED + "OFF" + lib.RST + "\n\n")
	}

	fmt.Printf(lib.BOLD + "  Enrolled AS Certificates:\n\n" + lib.RST)
	fmt.Printf(lib.CYN +
		"  +--------+--------------------------------------+\n" +
		"  |  ASN   | Certificate Fingerprint              |\n" +
		"  +--------+--------------------------------------+\n" + lib.RST)
	for i := range lib.Network {
		a := &lib.Network[i]
		if !a.PKIEnabled {
			continue
		}
		fmt.Printf(lib.CYN+"  | "+lib.RST+"AS%-5d"+lib.CYN+" | "+lib.RST+
			lib.GRN+"%-36s"+lib.RST+lib.CYN+" |\n"+lib.RST, a.ASN, a.KeyFP)
	}
	fmt.Printf(lib.CYN +
		"  +--------+--------------------------------------+\n" + lib.RST)

	fmt.Printf(lib.BOLD + "\n  Published ROAs (Route Origin Authorisations):\n\n" + lib.RST)
	fmt.Printf(lib.CYN +
		"  +--------+---------------------+---------+-------------------+\n" +
		"  |  ASN   | Prefix              | MaxLen  | Expires           |\n" +
		"  +--------+---------------------+---------+-------------------+\n" + lib.RST)
	for _, r := range lib.RPKI.ROAs() {
		fmt.Printf(lib.CYN+"  | "+lib.RST+"AS%-5d"+lib.CYN+" | "+lib.RST+
			"%-19s"+lib.CYN+" | "+lib.RST+"/%-6d"+lib.CYN+" | "+lib.RST+
			"%-17s"+lib.CYN+" |\n"+lib.RST,
			r.ASN, r.Prefix, r.MaxLen, r.Expires.Format("2006-01-02 15:04"))
	}
	fmt.Printf(lib.CYN +
		"  +--------+---------------------+---------+-------------------+\n" + lib.RST)
	fmt.Printf(lib.DIM + "\n  Verdicts: " + lib.RST +
		lib.GRN + "VALID" + lib.RST + " = ROA authorises origin  |  " +
		lib.RED + "INVALID" + lib.RST + " = ROA covers prefix, origin not authorised  |  " +
		lib.DIM + "NOTFOUND" + lib.RST + " = no covering ROA (accepted)\n" + lib.RST)
}

// ── ShowPkt ───────────────────────────────────────────────────────────────────

// ShowPkt prints the full result of a single packet-routing trace.
func ShowPkt(p *lib.Packet) {
	util.Hdr("PACKET ROUTING TRACE")
	srcName := "?"
	if si := util.FindAS(p.SrcASN); si >= 0 {
		srcName = lib.Network[si].Name
	}
	fmt.Printf("  Source IP    : "+lib.YLW+"%s"+lib.RST+"  (AS%d – %s)\n",
		p.Src, p.SrcASN, srcName)
	fmt.Printf("  Destination  : "+lib.YLW+"%s\n"+lib.RST, p.Dst)
	fmt.Printf("\n  Path taken   : ")
	for i, hop := range p.Hops {
		fmt.Printf(lib.CYN+"AS%d"+lib.RST, hop)
		if idx := util.FindAS(hop); idx >= 0 {
			fmt.Printf("(%s)", lib.Network[idx].Name)
		}
		if i < len(p.Hops)-1 {
			fmt.Printf(lib.YLW + " ---> " + lib.RST)
		}
	}
	fmt.Printf("\n\n  Result       : ")
	if p.Dropped {
		fmt.Printf(lib.RED+lib.BOLD+"DROPPED    "+lib.RST+
			lib.RED+"%s\n"+lib.RST, p.Reason)
	} else {
		fmt.Printf(lib.GRN + lib.BOLD + "DELIVERED SUCCESSFULLY\n" + lib.RST)
	}
	fmt.Printf("\n")
}

// ── ShowMenu ──────────────────────────────────────────────────────────────────

// ShowMenu renders the numbered option list to stdout.
func ShowMenu() {
	fmt.Printf(lib.BOLD + lib.CYN +
		"\n  +=============================================================+\n" +
		"  |              BGP SIMULATION  --  MAIN MENU                 |\n" +
		"  +=============================================================+\n" + lib.RST)

	fmt.Printf(lib.CYN + "  |" + lib.RST + lib.BOLD +
		"  VIEW ──────────────────────────────────────────────────" + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "  |" + lib.RST +
		"   1)  Network Topology                                " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "  |" + lib.RST +
		"   2)  BGP Session Status                              " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "  |" + lib.RST +
		"   3)  BGP Routing Tables.                             " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "  |" + lib.RST +
		"   4)  Event Log                                       " + lib.CYN + "|\n" + lib.RST)

	fmt.Printf(lib.CYN + "  |" + lib.RST + lib.BOLD +
		"  BGP OPERATIONS ────────────────────────────────────────" + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "  |" + lib.RST +
		"   5)  Establish BGP Sessions                          " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "  |" + lib.RST +
		"   6)  Run BGP Route Advertisement                     " + lib.CYN + "|\n" + lib.RST)

	fmt.Printf(lib.CYN + "  |" + lib.RST + lib.BOLD +
		"  PACKET SIMULATION ──────────────────────────────────────" + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "  |" + lib.RST +
		"   7)  Send a Packet                                   " + lib.CYN + "|\n" + lib.RST)

	fmt.Printf(lib.CYN + "  |" + lib.RST + lib.BOLD +
		"  ATTACK SIMULATIONS ─────────────────────────────────────" + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "  |" + lib.RST + lib.RED +
		"   8)  Simulate BGP Route Hijack                       " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "  |" + lib.RST + lib.YLW +
		"   9)  Simulate BGP Blackhole                          " + lib.CYN + "|\n" + lib.RST)

	fmt.Printf(lib.CYN + "  |" + lib.RST + lib.BOLD +
		"  PKI / RPKI ───────────────────────────────────────────" + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "  |" + lib.RST + lib.GRN +
		"  12)  RPKI / PKI Trust Store                         " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "  |" + lib.RST + lib.GRN +
		"  13)  Enable PKI for an AS                           " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "  |" + lib.RST + lib.GRN +
		"  14)  Run Secured Hijack Demo                        " + lib.CYN + "|\n" + lib.RST)

	fmt.Printf(lib.CYN + "  |" + lib.RST + lib.BOLD +
		"  SYSTEM ──────────────────────────────────────────" + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "  |" + lib.RST +
		"  15)  Restore Network to Normal State                 " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "  |" + lib.RST +
		"  16)  Exit                                            " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN +
		"  +=============================================================+\n" + lib.RST)
	fmt.Printf(lib.BOLD + "Enter choice: " + lib.RST)
}

// ── Interactive Action Handlers ───────────────────────────────────────────────

// DoSend handles option 7: interactive hop-by-hop packet trace.
func DoSend() {
	util.Hdr("SEND A PACKET")
	fmt.Printf("  Active ASes (possible sources):\n")
	for _,asn := range lib.SystemDisplayOrder {
		if lib.Network[asn].Alive {
			fmt.Printf("    AS%d  %-22s  Router-ID: %s\n",
				asn, lib.Network[asn].Name, lib.Network[asn].RID)
		}
	}
	fmt.Printf("\n  Enter source AS number: ")
	src, err := util.ReadInt()
	if err != nil {
		fmt.Printf(lib.RED + "  Invalid input — please enter a valid AS number.\n" + lib.RST)
		return
	}
	fmt.Printf("\n  Available destination prefixes:\n")
	for _,asn := range lib.SystemDisplayOrder {
		if lib.Network[asn].Alive {
			for _, pfx := range lib.Network[asn].Prefixes {
				fmt.Printf("    [AS%d]  %s\n", asn, pfx)
			}
		}
	}
	fmt.Printf("\n  Enter destination prefix (e.g. 192.168.2.0/24): ")
	dst := util.ReadString()
	fmt.Println()
	pkt := util.SendPacket(src, dst)
	ShowPkt(&pkt)
}

// DoHijack handles option 8: interactive BGP route-hijack simulation.
func DoHijack() {
	util.Hdr("BGP ROUTE HIJACK")
	fmt.Printf("  Active ASes:\n")
	for _,asn := range lib.SystemDisplayOrder {
		if lib.Network[asn].Alive {
			fmt.Printf("    AS%d  %s\n", asn, lib.Network[asn].Name)
		}
	}
	fmt.Printf("\n  Enter attacker AS number: ")
	atk, err := util.ReadInt()
	if err != nil {
		fmt.Printf(lib.RED + "  Invalid input.\n" + lib.RST)
		return
	}
	fmt.Printf("  Enter victim prefix to hijack (e.g. 203.0.113.0/24): ")
	pfx := util.ReadString()
	util.SimHijack(atk, pfx)
	fmt.Printf(lib.RED +
		"\n  Hijack injected.  Use option 3 to inspect routing tables.\n" + lib.RST)
}

// DoBlackhole handles option 9: interactive BGP blackhole simulation.
func DoBlackhole() {
	util.Hdr("BGP BLACKHOLE")
	fmt.Printf("  Active ASes:\n")
	for _,asn := range lib.SystemDisplayOrder {
		if lib.Network[asn].Alive {
			fmt.Printf("    AS%d  %s\n", asn, lib.Network[asn].Name)
		}
	}
	fmt.Printf("\n  Enter AS number to blackhole: ")
	tgt, err := util.ReadInt()
	if err != nil {
		fmt.Printf(lib.RED + "  Invalid input.\n" + lib.RST)
		return
	}
	util.SimBlackhole(tgt)
	fmt.Printf(lib.RED+
		"\n  Blackhole applied.  AS%d is now unreachable.\n"+lib.RST, tgt)
}

// DoEnablePKI handles option 13: enroll a legacy AS in the RPKI.
func DoEnablePKI() {
	util.Hdr("ENABLE PKI FOR AN AS")
	fmt.Printf("  Legacy (unenrolled) ASes:\n")
	any := false
	for i := range lib.Network {
		if !lib.Network[i].PKIEnabled {
			fmt.Printf("    AS%d  %s\n", lib.Network[i].ASN, lib.Network[i].Name)
			any = true
		}
	}
	if !any {
		fmt.Printf(lib.GRN + "  All ASes are already enrolled in the RPKI.\n" + lib.RST)
		return
	}
	fmt.Printf("\n  Enter AS number to enroll: ")
	asn, err := util.ReadInt()
	if err != nil {
		fmt.Printf(lib.RED + "  Invalid input.\n" + lib.RST)
		return
	}
	if util.EnablePKI(asn) {
		fmt.Printf(lib.GRN+
			"\n  AS%d enrolled — certificate issued and ROAs published.\n"+lib.RST, asn)
		fmt.Printf("  Run option 6 (Route Advertisement) to re-converge under ROV.\n")
	} else {
		fmt.Printf(lib.RED+
			"\n  Could not enroll AS%d (unknown, offline, or already enrolled).\n"+lib.RST, asn)
	}
}

// DoSecuredHijack handles option 14: a guided demo that injects a
// hijack against a PKI-protected prefix and shows the RPKI verdict.
func DoSecuredHijack() {
	util.Hdr("SECURED HIJACK DEMO (RPKI)")
	fmt.Printf("  PKI-protected victim ASes:\n")
	for i := range lib.Network {
		if lib.Network[i].PKIEnabled && lib.Network[i].Alive {
			fmt.Printf("    AS%d  %-22s  prefixes: %s\n",
				lib.Network[i].ASN, lib.Network[i].Name,
				strings.Join(lib.Network[i].Prefixes, ", "))
		}
	}
	fmt.Printf("\n  Enter victim AS number: ")
	victim, err := util.ReadInt()
	if err != nil {
		fmt.Printf(lib.RED + "  Invalid input.\n" + lib.RST)
		return
	}
	vi := util.FindAS(victim)
	if vi < 0 || !lib.Network[vi].PKIEnabled {
		fmt.Printf(lib.RED +
			"  Victim must be a live PKI-enabled AS (see list above).\n" + lib.RST)
		return
	}
	pfx := lib.Network[vi].Prefixes[0]

	fmt.Printf("  Enter attacker AS number (any other live AS): ")
	atk, err := util.ReadInt()
	if err != nil || atk == victim {
		fmt.Printf(lib.RED + "  Invalid attacker.\n" + lib.RST)
		return
	}
	if util.FindAS(atk) < 0 {
		fmt.Printf(lib.RED + "  Attacker AS not found or offline.\n" + lib.RST)
		return
	}

	fmt.Printf(lib.BOLD+"\n  Injecting hijack: AS%d falsely originates %s (owned by AS%d)...\n\n"+lib.RST,
		atk, pfx, victim)
	util.SimHijack(atk, pfx)

	fmt.Printf(lib.GRN + "\n  Demo complete.  Interpretation:\n" + lib.RST)
	fmt.Printf("    - Attacker PKI-enabled : UPDATE REJECTED — ROA INVALID (see log, option 4)\n")
	fmt.Printf("    - Attacker legacy      : UPDATE accepted but FLAGGED ROA-invalid\n")
	fmt.Printf("      (option 3 marks flagged routes; option 13 closes this gap)\n")
}

// ── Run ───────────────────────────────────────────────────────────────────────

// Run starts the interactive simulation loop.
// It does not return until the user selects option 12 (Exit).
func Run() {
	for {
		ShowMenu()

		choice, err := util.ReadInt()
		if err != nil {
			fmt.Printf(lib.RED +
				"  Invalid input — please enter a number between 1 and 16.\n" + lib.RST)
			util.PauseKey()
			continue
		}
		util.Clr()

		switch choice {
		case 1:
			ShowTopology()
			util.PauseKey()
		case 2:
			ShowSessions()
			util.PauseKey()
		case 3:
			ShowRoutes()
			util.PauseKey()
		case 4:
			ShowLogs()
			util.PauseKey()
		case 5:
			util.BGPEstablish()
			ShowSessions()
			fmt.Printf(lib.GRN + "\n  BGP sessions established!\n" + lib.RST)
			util.PauseKey()
		case 6:
			util.BGPAdvertise()
			ShowRoutes()
			fmt.Printf(lib.GRN +
				"\n  Route advertisement complete.  Network converged.\n" + lib.RST)
			util.PauseKey()
		case 7:
			DoSend()
			util.PauseKey()
		case 8:
			DoHijack()
			util.PauseKey()
		case 9:
			DoBlackhole()
			util.PauseKey()
		case 12:
			ShowPKI()
			util.PauseKey()
		case 13:
			DoEnablePKI()
			util.PauseKey()
		case 14:
			DoSecuredHijack()
			util.PauseKey()
		case 15:
			util.Restore()
			fmt.Printf(lib.GRN + "\n  Network restored to default state.\n" + lib.RST)
			util.PauseKey()
		case 16:
			fmt.Printf(lib.CYN + "\n  Goodbye!  BGP Simulation terminated.\n\n" + lib.RST)
			return
		default:
			fmt.Printf(lib.RED +
				"  Unknown option\n" + lib.RST)
			util.PauseKey()
		}
	}
}
