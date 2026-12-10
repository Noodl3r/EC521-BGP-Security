/*
 * main/display/menu.go
 * All CLI visualisation functions, the interactive menu, per-option
 * action handlers, main run loop.
 */
package display

import (
	"bgpsim/lib"
	"bgpsim/pki"
	"bgpsim/util"
	"fmt"
	"strings"
)

// ── ShowTopology ──────────────────────────────────────────────────────────────

// ShowTopology prints the ASCII network diagram and the AS summary table.
func ShowTopology() {
	util.Hdr("NETWORK TOPOLOGY")
	fmt.Print(lib.BOLD + "  Network Diagram:\n\n" + lib.RST)
	fmt.Print(
		"" + lib.GRN + "[AS3 Enterprise-A]\n" + lib.RST +
			"          |\n" +
			"          |\n" +
			"" + lib.CYN + "[AS1 TierOne ISP]" + lib.RST +
			" ------ " +
			lib.CYN + "[AS2 Regional ISP]" + lib.RST +
			" ------ " +
			lib.GRN + "[AS4 Enterprise-B]\n" + lib.RST +
			"          |" + "                          " + "|                    |\n" +
			"          |" + "                          " + "|                    |\n" +
			lib.YLW + " [AS5 DataCenter/CDN]" + lib.RST + "----------------+                    |\n" +
			"               |" + "              	     " + "|                    |\n" +
			"               |" + "              	     " + "|                    |\n" +
			" " + lib.GRN + "[AS6 Enterprise-C]" + lib.RST +
			" ------ " +
			lib.MAG + "[AS7 University]" + lib.RST + " --------------+\n\n")

	fmt.Printf(lib.BOLD + "  Direct eBGP Sessions:\n" + lib.RST)
	for _, asn := range lib.SystemDisplayOrder {
		for _, peerASN := range lib.SystemDisplayOrder {
			if peerASN <= asn {
				continue
			}
			if _, connected := lib.Network[asn].Peers[peerASN]; !connected {
				continue
			}
			fmt.Printf("    AS%d (%s) <--> AS%d (%s)\n",
				asn, lib.Network[asn].Name, peerASN, lib.Network[peerASN].Name)
		}
	}
	fmt.Println()
	fmt.Printf(lib.BOLD + "  AS Summary Table:\n\n" + lib.RST)
	fmt.Printf(lib.CYN +
		"  +--------+--------------------+------------+----------------------------+--------------+\n" +
		"  |  ASN   | Name               | Router-ID  | Owned Prefixes             | PKI          |\n" +
		"  +--------+--------------------+------------+----------------------------+--------------+\n" + lib.RST)

	for _, asn := range lib.SystemDisplayOrder {
		statusColor := lib.GRN
		if !lib.Network[asn].Alive {
			statusColor = lib.RED
		}

		firstPfx := ""
		if len(lib.Network[asn].Prefixes) > 0 {
			firstPfx = lib.Network[asn].Prefixes[0].Representation
		}

		var pkiStrings []string = nil
		pkiCell := lib.DIM + " --         " + lib.RST
		if lib.Network[asn].ROVEnabled {
			pkiStrings = append(pkiStrings, "ROV")
		}
		if lib.Network[asn].ASPAEnabled {
			pkiStrings = append(pkiStrings, "ASPA")
		}
		if pkiStrings != nil {
			pkiCell = fmt.Sprintf("%s%-12s%s",lib.GRN,strings.Join(pkiStrings, ", "),lib.RST)
		}

		fmt.Printf(lib.CYN+"  | "+lib.RST+"%sAS%-4d%s"+lib.CYN+" | "+lib.RST+
			"%-18s"+lib.CYN+" | "+lib.RST+"%-10s"+lib.CYN+" | "+lib.RST+
			"%-26s"+lib.CYN+" | "+lib.RST+"%-12s"+lib.CYN+" |\n"+lib.RST,
			statusColor, asn, lib.RST,
			lib.Network[asn].Name, lib.Network[asn].RID.Representation, firstPfx, pkiCell)
		for p := 1; p < len(lib.Network[asn].Prefixes); p++ {
			fmt.Printf(lib.CYN+
				"  |        |                    |            | "+lib.RST+
				"%-26s"+lib.CYN+" |              |\n"+lib.RST, lib.Network[asn].Prefixes[p].Representation)
		}
		if !lib.Network[asn].Alive {
			fmt.Printf(lib.CYN +
				"  |        |                    |            | " + lib.RED +
				"** OFFLINE / BLACKHOLED ** " + lib.RST + lib.CYN + "|              |\n" + lib.RST)
		}
	}
	fmt.Printf(lib.CYN +
		"  +--------+--------------------+------------+----------------------------+--------------+\n" + lib.RST)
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
	for _, asn := range lib.SystemDisplayOrder {
		for _, peerASN := range lib.SystemDisplayOrder {
			peer, ok := lib.Network[asn].Peers[peerASN]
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

// ShowRoutes prints the full Routing Table for every AS.
func ShowRoutes() {
	util.Hdr("BGP ROUTING TABLES")

	for _, asn := range lib.SystemDisplayOrder {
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
		for _, prefixAsn := range lib.SystemDisplayOrder {
			for _, prefix := range lib.Network[prefixAsn].Prefixes {
				rt, ok := lib.Network[asn].RoutingTable[prefix.Representation]
				if ok && rt.Valid {
					shown++
					srcColor := lib.CYN
					switch rt.Src {
					case "LOCAL":
						srcColor = lib.GRN
					case "HIJACK":
						srcColor = lib.RED
					}
					fmt.Printf(lib.CYN+"  | "+lib.RST+"%-19s"+lib.CYN+" | "+lib.RST+
						"%-28s"+lib.CYN+" | %s%-6s%s"+lib.CYN+" | "+lib.RST+
						"%-5d"+lib.CYN+" |\n"+lib.RST,
						rt.Prefix.Representation, util.PathToStr(rt.Path),
						srcColor, rt.Src, lib.RST, rt.LocalPref)
				}
				if true {
					continue
				}
				for _, rejected := range lib.Network[asn].RIBTable[prefix.Representation] {
					if rejected.Valid || !rejected.ROAInvalid {
						continue
					}
					shown++
					fmt.Printf(lib.CYN+"  | "+lib.RST+"%-19s"+lib.CYN+" | "+lib.RST+
						"%-28s"+lib.CYN+" | "+lib.MAG+"%-6s"+lib.CYN+" | "+lib.RST+
						"%-5d"+lib.CYN+" |"+lib.RST+"\n",
						rejected.Prefix.Representation, util.PathToStr(rejected.Path),
						"REJECT", rejected.LocalPref)
				}
			}
		}
		if shown == 0 {
			fmt.Printf("  |  (no routes — run BGP advertisement first)" +
				"                          |\n")
		}
		fmt.Printf(lib.CYN +
			"  +---------------------+------------------------------+" +
			"--------+-------+\n" + lib.RST)
	}
	fmt.Printf(lib.DIM + "\n  Source: " + lib.RST +
		lib.GRN + "LOCAL" + lib.RST + " = owned  |  " +
		lib.CYN + "eBGP" + lib.RST + " = learned externally  |  " +
		lib.RED + "HIJACK" + lib.RST + " = fraudulent announcement  |  " +
		lib.MAG + "REJECT" + lib.RST + " = update blocked by ROV  |  " + lib.RST)
}

// ── ShowRIBTable ────────────────────────────────────────────────────────────────

// ShowRIBTable prints the full BGP RIB (Routing Information Base) for every AS.
func ShowRIBTable() {
	util.Hdr("BGP ROUTING INFORMATION BASES")
	var (
		subrouteTable []lib.Route
		ok bool
		selected string
	)

	for _, asn := range lib.SystemDisplayOrder {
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
			"  +-----+-----------------------+------------------------------+" +
			"--------+-------+\n" +
			"  |     | Prefix                | AS Path                      |" +
			" Source | LPref |\n" +
			"  +-----+-----------------------+------------------------------+" +
			"--------+-------+\n" + lib.RST)
		shown := 0
		for _, prefixASN := range lib.SystemDisplayOrder {
			for _, prefix := range lib.Network[prefixASN].Prefixes {
				if subrouteTable, ok = lib.Network[asn].RIBTable[prefix.Representation];
					!ok || subrouteTable == nil {
					continue
				}
				for routeIndex := range subrouteTable {
					route := &subrouteTable[routeIndex]
					if route.Valid {
						shown++
						srcColor := lib.CYN
						switch route.Src {
						case "LOCAL":
							srcColor = lib.GRN
						case "HIJACK":
							srcColor = lib.RED
						}

						if lib.Network[asn].RoutingTable[prefix.Representation] == route {
							selected = lib.GRN + "*" + lib.RST
						} else {
							selected = " "
						}

						fmt.Printf(lib.CYN+"  | "+lib.RST+"%-3d"+lib.CYN+" | "+lib.RST+
							"%s %-19s"+lib.CYN+" | "+lib.RST+"%-28s"+lib.CYN+
							" | %s%-6s"+lib.CYN+" | "+lib.RST+"%-5d"+lib.CYN+
							" |\n"+lib.RST,
							shown, selected, prefix.Representation,
							util.PathToStr(route.Path), srcColor,
							route.Src, route.LocalPref)
						continue
					}
					if !route.ROAInvalid {
						continue
					}
					shown++
					fmt.Printf(lib.CYN+"  | "+lib.RST+"%-3d"+lib.CYN+" | "+lib.RST+
						"  %-19s"+lib.CYN+" | "+lib.RST+"%-28s"+lib.CYN+
						" | "+lib.MAG+"%-6s"+lib.CYN+" | "+lib.RST+
						"%-5d"+lib.CYN+" |"+lib.RST+"\n",
						shown, prefix.Representation,
						util.PathToStr(route.Path), "REJECT", route.LocalPref)
				}
			}
		}
		if shown == 0 {
			fmt.Printf("  |  (no routes — run BGP advertisement first)" +
				"                          |\n")
		}
		fmt.Printf(lib.CYN +
			"  +-----+-----------------------+------------------------------+" +
			"--------+-------+\n" + lib.RST)
	}
	fmt.Printf(lib.DIM + "\n  Source: " + lib.RST +
		lib.GRN + "LOCAL" + lib.RST + " = owned  |  " +
		lib.CYN + "eBGP" + lib.RST + " = learned externally  |  " +
		lib.RED + "HIJACK" + lib.RST + " = fraudulent announcement  |  " +
		lib.MAG + "REJECT" + lib.RST + " = update blocked by ROV  |  " + lib.RST)
}

// ── ShowLogs ──────────────────────────────────────────────────────────────────

// ShowLogs prints the most recent 40 entries from the simulation event log.
func ShowLogs() {
	util.Hdr("SIMULATION EVENT LOG")
	start := 0
	/*
		if len(lib.EventLog) > 40 {
			start = len(lib.EventLog) - 40
		}
	*/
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
	if pki.RPKI == nil {
		fmt.Printf(lib.DIM + "  RPKI is not enabled. Use option 13 to enroll an AS.\n" + lib.RST)
		return
	}

	fmt.Printf(lib.BOLD + "  Trust Anchor:\n\n" + lib.RST)
	fmt.Printf("    CA : "+lib.CYN+"%s"+lib.RST+"\n", pki.RPKI.CA.Subject.CommonName)

	fmt.Printf("    ROV enforcement: ")
	if lib.ROVEnabled {
		fmt.Printf(lib.GRN + "ON" + lib.RST + "\n")
	} else {
		fmt.Printf(lib.RED + "OFF" + lib.RST + "\n")
	}

	fmt.Printf("    ASPA enforcement: ")
	if lib.ASPAEnabled {
		fmt.Printf(lib.GRN + "ON" + lib.RST + "\n\n")
	} else {
		fmt.Printf(lib.RED + "OFF" + lib.RST + "\n\n")
	}

	fmt.Printf(lib.BOLD + "  Enrolled AS Certificates:\n\n" + lib.RST)
	fmt.Printf(lib.CYN +
		"  +--------+--------------------------------------+\n" +
		"  |  ASN   | Certificate Fingerprint              |\n" +
		"  +--------+--------------------------------------+\n" + lib.RST)
	for _, asn := range lib.SystemDisplayOrder {
		system := lib.Network[asn]
		if !(system.ROVEnabled || system.ASPAEnabled) {
			continue
		}
		fmt.Printf(lib.CYN+"  | "+lib.RST+"AS%-4d"+lib.CYN+" | "+lib.RST+
			lib.GRN+"%-36s"+lib.RST+lib.CYN+" |\n"+lib.RST, asn, system.KeyFP)
	}
	fmt.Printf(lib.CYN +
		"  +--------+--------------------------------------+\n" + lib.RST)
	if len(pki.RPKI.ROAs()) > 0 {
		fmt.Printf(lib.BOLD + "\n  Published ROAs (Route Origin Authorizations):\n\n" + lib.RST)
		fmt.Printf(lib.CYN +
			"  +--------+---------------------+---------+-------------------+\n" +
			"  |  ASN   | Prefix              | MaxLen  | Expires           |\n" +
			"  +--------+---------------------+---------+-------------------+\n" + lib.RST)
		for _, r := range pki.RPKI.ROAs() {
			fmt.Printf(lib.CYN+"  | "+lib.RST+"AS%-4d"+lib.CYN+" | "+lib.RST+
				"%-19s"+lib.CYN+" | "+lib.RST+"/%-6d"+lib.CYN+" | "+lib.RST+
				"%-17s"+lib.CYN+" |\n"+lib.RST,
				r.ASN, r.Prefix.Representation, r.MaxLen, r.Expires.Format("2006-01-02 15:04"))
		}
		fmt.Printf(lib.CYN +
			"  +--------+---------------------+---------+-------------------+\n" + lib.RST)
	}

	if len(pki.RPKI.ASPAs()) > 0 {
		fmt.Printf(lib.BOLD + "\n  Published ASPAs (Autonomous System Provider Authorizations):\n\n" + lib.RST)
		fmt.Printf(lib.CYN +
			"  +--------+--------------+-------------------+\n" +
			"  |  ASN   | Provider ASN | Expires           |\n" +
			"  +--------+--------------+-------------------+\n" + lib.RST)
		for _, a := range pki.RPKI.ASPAs() {
			fmt.Printf(lib.CYN+"  | "+lib.RST+"AS%-4d"+lib.CYN+" | "+lib.RST+
				"AS%-10d"+lib.CYN+" | "+lib.RST+"%-17s"+lib.CYN+" |\n"+lib.RST,
				a.ASN, a.ProviderASN, a.Expires.Format("2006-01-02 15:04"))
		}
		fmt.Printf(lib.CYN +
			"  +--------+--------------+-------------------+\n" + lib.RST)
	}
	fmt.Printf(lib.DIM + "\n  Verdicts: " + lib.RST +
		lib.GRN + "VALID" + lib.RST + " = ROA authorizes origin  |  " +
		lib.RED + "INVALID" + lib.RST + " = ROA covers prefix, origin not authorized  |  " +
		lib.DIM + "NOTFOUND" + lib.RST + " = no covering ROA (accepted)\n" + lib.RST)
}

// ── ShowPkt ───────────────────────────────────────────────────────────────────

// ShowPkt prints the full result of a single packet-routing trace.
func ShowPkt(p *lib.Packet) {
	util.Hdr("PACKET ROUTING TRACE")
	srcName := "?"
	if si := util.FindAS(p.SourceASN); si >= 0 {
		srcName = lib.Network[si].Name
	}
	fmt.Printf("  Source IP    : "+lib.YLW+"%s"+lib.RST+"  (AS%d – %s)\n",
		p.SourceAddress.Representation, p.SourceASN, srcName)
	fmt.Printf("  Destination  : "+lib.YLW+"%s\n"+lib.RST, p.DestinationAddress.Representation)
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
		"\n+=============================================================+\n" +
		"|              BGP SIMULATION  --  MAIN MENU                  |\n" +
		"+=============================================================+\n" + lib.RST)

	fmt.Printf(lib.CYN + "|" + lib.RST + lib.BOLD +
		"  VIEW ───────────────────────────────────────────────────── " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "|" + lib.RST +
		"   1)  Network Topology                                      " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "|" + lib.RST +
		"   2)  BGP Session Status                                    " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "|" + lib.RST +
		"   3)  BGP Routing Tables                                    " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "|" + lib.RST +
		"   4)  BGP RIB Tables                                        " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "|" + lib.RST +
		"   5)  Event Log                                             " + lib.CYN + "|\n" + lib.RST)

	fmt.Printf(lib.CYN + "|" + lib.RST + lib.BOLD +
		"  BGP OPERATIONS ─────────────────────────────────────────── " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "|" + lib.RST +
		"   6)  Establish BGP Sessions                                " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "|" + lib.RST +
		"   7)  Run BGP Route Advertisement                           " + lib.CYN + "|\n" + lib.RST)

	fmt.Printf(lib.CYN + "|" + lib.RST + lib.BOLD +
		"  ACTIONS ────────────────────────────────────────────────── " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "|" + lib.RST +
		"   8)  Send a Packet                                         " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "|" + lib.RST + lib.RED +
		"   9)  Simulate BGP Route Hijack                             " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "|" + lib.RST + lib.RED +
		"   10)  Simulate Forced Origin Hijack                        " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "|" + lib.RST + lib.YLW +
		"   11)  Simulate BGP Blackhole                               " + lib.CYN + "|\n" + lib.RST)

	fmt.Printf(lib.CYN + "|" + lib.RST + lib.BOLD +
		"  PKI / RPKI ─────────────────────────────────────────────── " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "|" + lib.RST + lib.GRN +
		"  12)  RPKI / PKI Trust Store                                " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "|" + lib.RST + lib.GRN +
		"  13)  Enable ROV for an AS                                  " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "|" + lib.RST + lib.GRN +
		"  14)  Enable ASPA for an AS                                 " + lib.CYN + "|\n" + lib.RST)

	fmt.Printf(lib.CYN + "|" + lib.RST + lib.BOLD +
		"  SYSTEM ─────────────────────────────────────────────────── " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "|" + lib.RST +
		"  15)  Restore Network to Normal State                       " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN + "|" + lib.RST +
		"  16)  Exit                                                  " + lib.CYN + "|\n" + lib.RST)
	fmt.Printf(lib.CYN +
		"+=============================================================+\n" + lib.RST)
	fmt.Printf(lib.BOLD + "Enter choice: " + lib.RST)
}

// ── Interactive Action Handlers ───────────────────────────────────────────────

// DoSend handles option 8: interactive hop-by-hop packet trace.
func DoSend() {
	util.Hdr("SEND A PACKET")
	fmt.Printf("  Active ASes (possible sources):\n")
	for _, asn := range lib.SystemDisplayOrder {
		if lib.Network[asn].Alive {
			fmt.Printf("    AS%d  %-22s  Router-ID: %s\n",
				asn, lib.Network[asn].Name, lib.Network[asn].RID.Representation)
		}
	}
	fmt.Printf("\n  Enter source AS number: ")
	src, err := util.ReadInt()
	if err != nil {
		fmt.Printf(lib.RED + "  Invalid input — please enter a valid AS number.\n" + lib.RST)
		return
	}
	fmt.Printf("\n  Available destination prefixes:\n")
	for _, asn := range lib.SystemDisplayOrder {
		if lib.Network[asn].Alive {
			for _, pfx := range lib.Network[asn].Prefixes {
				fmt.Printf("    [AS%d]  %s\n", asn, pfx.Representation)
			}
		}
	}
	fmt.Printf("\n  Enter destination IPv4 address (e.g. 192.168.2.0): ")
	dst, err := lib.StringToIPAddress(util.ReadString())
	if err != nil {
		fmt.Printf(lib.RED + "  Invalid input.\n" + lib.RST)
		return
	}
	fmt.Println()
	pkt := util.SendRouteTestPacket(src, dst)
	ShowPkt(&pkt)
}

// DoHijack handles option 9: interactive BGP route-hijack simulation.
func DoHijack() {
	util.Hdr("BGP ROUTE HIJACK")
	fmt.Printf("  Active ASes:\n")
	for _, asn := range lib.SystemDisplayOrder {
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
	fmt.Printf("\n  Available victim prefixes:\n")
	for _, asn := range lib.SystemDisplayOrder {
		if lib.Network[asn].Alive {
			for _, pfx := range lib.Network[asn].Prefixes {
				fmt.Printf("    [AS%d]  %s\n", asn, pfx.Representation)
			}
		}
	}
	fmt.Printf("  Enter victim prefix to hijack (e.g. 203.0.113.0/24): ")
	pfx, err := lib.StringToIPAddress(util.ReadString())
	if err != nil {
		fmt.Printf(lib.RED + "  Invalid input.\n" + lib.RST)
		return
	}
	util.SimHijack(atk, pfx)
	fmt.Printf(lib.RED +
		"\n  Hijack injected.  Use option 3 to inspect routing tables.\n" + lib.RST)
}

// DoHijack handles option 10: interactive BGP route-hijack simulation.
func DoForcedOriginHijack() {
	util.Hdr("FORCED ORIGIN HIJACK")
	fmt.Printf("  Active ASes:\n")
	for _, asn := range lib.SystemDisplayOrder {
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
	fmt.Printf("\n  Available victim prefixes:\n")
	for _, asn := range lib.SystemDisplayOrder {
		if lib.Network[asn].Alive {
			for _, pfx := range lib.Network[asn].Prefixes {
				fmt.Printf("    [AS%d]  %s\n", asn, pfx.Representation)
			}
		}
	}
	fmt.Printf("  Enter victim prefix to hijack (e.g. 203.0.113.0/24): ")
	pfx, err := lib.StringToIPAddress(util.ReadString())
	if err != nil {
		fmt.Printf(lib.RED + "  Invalid input.\n" + lib.RST)
		return
	}
	util.SimForcedOriginHijack(atk, pfx)
	fmt.Printf(lib.RED +
		"\n  Hijack injected.  Use option 3 to inspect routing tables.\n" + lib.RST)
}

// DoBlackhole handles option 11: interactive BGP blackhole simulation.
func DoBlackhole() {
	util.Hdr("BGP BLACKHOLE")
	fmt.Printf("  Active ASes:\n")
	for _, asn := range lib.SystemDisplayOrder {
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

// DoEnableROA handles option 13: enroll an AS in the RPKI with ROV enabled.
func DoEnableROV() {
	util.Hdr("ENABLE ROV FOR AN AS")
	fmt.Printf("  Unenrolled ASes:\n")
	any := false
	for _, asn := range lib.SystemDisplayOrder {
		if !lib.Network[asn].ROVEnabled {
			fmt.Printf("    AS%d  %s\n", asn, lib.Network[asn].Name)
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
	if util.EnableROV(asn) {
		fmt.Printf(lib.GRN+
			"\n  AS%d enrolled — certificate issued and ROAs published.\n"+lib.RST, asn)
		fmt.Printf("  Run option 7 (Route Advertisement) to re-converge under ROV.\n")
	} else {
		fmt.Printf(lib.RED+
			"\n  Could not enroll AS%d (unknown, offline, or already enrolled).\n"+lib.RST, asn)
	}
}

// DoEnableASPA handles option 14: enroll an AS in the RPKI with ASPA enabled.
func DoEnableASPA() {
	util.Hdr("ENABLE ASPA FOR AN AS")
	fmt.Printf("  Unenrolled ASes:\n")
	any := false
	for _, asn := range lib.SystemDisplayOrder {
		if !lib.Network[asn].ASPAEnabled {
			fmt.Printf("    AS%d  %s\n", asn, lib.Network[asn].Name)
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
	if util.EnableASPA(asn) {
		fmt.Printf(lib.GRN+
			"\n  AS%d enrolled — certificate issued and ASPA published.\n"+lib.RST, asn)
	} else {
		fmt.Printf(lib.RED+
			"\n  Could not enroll AS%d (unknown, offline, or already enrolled).\n"+lib.RST, asn)
	}
}

// ── Run ───────────────────────────────────────────────────────────────────────

// Run starts the interactive simulation loop.
// It does not return until the user selects option 12 (Exit).
func Run() {
	for {
		util.Clr()
		ShowMenu()

		choice, err := util.ReadInt()
		util.Clr()
		if err != nil {
			fmt.Printf(lib.RED +
				"  Invalid input — please enter a number between 1 and 16.\n" + lib.RST)
			util.PauseKey()
			continue
		}

		switch choice {
		case 1:
			ShowTopology()
		case 2:
			ShowSessions()
		case 3:
			ShowRoutes()
		case 4:
			ShowRIBTable()
		case 5:
			ShowLogs()
		case 6:
			util.BGPEstablish()
			ShowSessions()
			fmt.Printf(lib.GRN + "\n  BGP sessions established!\n" + lib.RST)
		case 7:
			util.BGPAdvertise()
			ShowRoutes()
			fmt.Printf(lib.GRN +
				"\n  Route advertisement complete.  Network converged.\n" + lib.RST)
		case 8:
			DoSend()
		case 9:
			DoHijack()
		case 10:
			DoForcedOriginHijack()
		case 11:
			DoBlackhole()
		case 12:
			ShowPKI()
		case 13:
			DoEnableROV()
		case 14:
			DoEnableASPA()
		case 15:
			util.Restore()
			fmt.Printf(lib.GRN + "\n  Network restored to default state.\n" + lib.RST)
		case 16:
			fmt.Printf(lib.CYN + "\n  Goodbye!  BGP Simulation terminated.\n\n" + lib.RST)
			return
		default:
			fmt.Printf(lib.RED +
				"  Unknown option\n" + lib.RST)
		}
		util.PauseKey()
	}
}
