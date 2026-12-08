package util

import (
	"bgpsim/lib"
	"fmt"
	"strings"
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
			establishPeer(sourceASN,peerASN)
		}
	}
	LogAdd("=== All BGP sessions are now ESTABLISHED ===", 3)
}

// Attempts to establish a BGP peer session between sourceASN and peerASN
func establishPeer(sourceASN int, peerASN int) {
	var packet lib.Packet
	if(lib.Network[peerASN].Peers[sourceASN].State == lib.Idle ||
	lib.Network[peerASN].Peers[sourceASN].State == lib.Idle) {
		// Attempt TCP connection between ASNs
		packet = CreatePacket(sourceASN, lib.Network[peerASN].RID, lib.TcpPacket)
		packet.Contents["SYN"]="" // Set the SYN flag on packet
		RoutePacketThroughNetwork(&packet)

		// Check that the 3-way handshake completed correctly
		if lib.Network[sourceASN].Peers[peerASN].State < lib.Connect_Established ||
		lib.Network[peerASN].Peers[sourceASN].State < lib.Connect_Established {
			// Connection failed, abort
			lib.Network[sourceASN].Peers[peerASN].State = lib.Active
			lib.Network[peerASN].Peers[sourceASN].State = lib.Active
			LogAdd(fmt.Sprintf("[TCP] AS%d <--> AS%d  ==> FAILED TO ESTABLISH",
			sourceASN, peerASN), 2)
			return
		}
		LogAdd(fmt.Sprintf("[TCP] AS%d initiated TCP connection to AS%d",
			sourceASN, peerASN), 0)
	}

	// TCP connection established, send OPEN messages
	lib.Network[sourceASN].Peers[peerASN].State = lib.OpenSent
	packet = CreatePacket(sourceASN, lib.Network[peerASN].RID, lib.EstablishPacket)
	packet.Contents["OPEN"] = ""
	RoutePacketThroughNetwork(&packet)

	// Confirm that opens were received
	if lib.Network[sourceASN].Peers[peerASN].State < lib.OpenConfirm ||
	lib.Network[peerASN].Peers[sourceASN].State < lib.OpenConfirm {
		LogAdd(fmt.Sprintf("[OPEN] AS%d <--> AS%d  ==> FAILED TO ESTABLISH",
		sourceASN, peerASN), 2)
		return
	}

	// Opens confirmed, send KEEPALIVE messages
	packet = CreatePacket(sourceASN, lib.Network[peerASN].RID, lib.EstablishPacket)
	packet.Contents["KEEPALIVE"] = ""
	RoutePacketThroughNetwork(&packet)

	// Confirm that keepalives were received and peers are fully established
	if lib.Network[sourceASN].Peers[peerASN].State != lib.Established ||
	lib.Network[peerASN].Peers[sourceASN].State != lib.Established {
		LogAdd(fmt.Sprintf("[KEEPALIVE] AS%d <--> AS%d  ==> FAILED TO ESTABLISH",
		sourceASN, peerASN), 2)
		return
	}

	// Connection established
	LogAdd(fmt.Sprintf("[KEEPALIVE] AS%d <--> AS%d  ==> ESTABLISHED",
		sourceASN, peerASN), 4)
	lib.Network[sourceASN].Peers[peerASN].IsFreshConnection = true
	lib.Network[peerASN].Peers[sourceASN].IsFreshConnection = true
}

// ── BGP Route Advertisement ───────────────────────────────────────────────────

// BGPAdvertise runs the full route-advertisement cycle until convergence.
// Repeated passes propagate routes to build a BGP routing table
func BGPAdvertise() {
	LogAdd("=== BGP Route Advertisement ===", 0)

	// Repeated propagation passes
	for pass := 0; pass < lib.BGPAdvertisementSteps; pass++ {
		// Go through every active peer session and build packets from current information
		packets := []lib.Packet{}
		pathString := ""
		for asn, system := range lib.Network {
			if !system.Alive {
				continue
			}
			fullAdvertisement := make(map[string]string)
			updateAdvertisement := make(map[string]string)
			for prefix, route := range system.RoutingTable {
				source := ""
				if route.Src == "HIJACK" {
					source = ";HIJACK"
				}
				if len(route.Path) == 0 {
					fullAdvertisement[prefix] = fmt.Sprintf("%d;%d%s", asn, route.LocalPref, source)
				} else {
					pathString = strings.Trim(strings.ReplaceAll(fmt.Sprint(route.Path)," ",","),"[]")
					fullAdvertisement[prefix] = fmt.Sprintf("%d,%s;%d%s",asn,pathString,route.LocalPref,source)
				}
				if route.IsNewRoute {
					updateAdvertisement[prefix] = fullAdvertisement[prefix]
					route.IsNewRoute = false
				}
			}
			for peerASN, peer := range system.Peers {
				if peer.State != lib.Established {
					continue
				}
				if !peer.IsFreshConnection && len(updateAdvertisement) == 0 {
					// No update to send
					continue
				}
				newPacket := CreatePacket(asn,lib.Network[peerASN].RID,lib.AdvertisePacket)
				if peer.IsFreshConnection {
					newPacket.Contents = fullAdvertisement
					peer.IsFreshConnection = false
				} else {
					newPacket.Contents = updateAdvertisement
				}
				packets = append(packets, newPacket)
			}
		}

		// Send all packets in order
		for packetIndex := range packets {
			RoutePacketThroughNetwork(&packets[packetIndex])
		}
	}
	LogAdd("=== Network converged: all prefixes reachable ===", 3)
}
