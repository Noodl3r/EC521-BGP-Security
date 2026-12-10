package util

import (
	"bgpsim/lib"
	"bgpsim/pki"
	"encoding/hex"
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
			establishPeer(sourceASN, peerASN)
		}
	}
	LogAdd("=== All BGP sessions are now ESTABLISHED ===", 3)
}

// Attempts to establish a BGP peer session between sourceASN and peerASN
func establishPeer(sourceASN int, peerASN int) {
	var packet lib.Packet
	if lib.Network[sourceASN].Peers[peerASN].State == lib.Idle {
		// Attempt TCP connection between ASNs
		packet = CreatePacket(sourceASN, lib.Network[peerASN].RID, lib.TcpPacket)
		packet.Contents["SYN"] = "" // Set the SYN flag on packet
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
		sourceASN, peerASN), 3)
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
		for asn, system := range lib.Network {
			if !system.Alive {
				continue
			}
			fullAdvertisement := make(map[string]string)
			updateAdvertisement := make(map[string]string)
			fullRouteUpdates := make(map[string]lib.RouteUpdate)
			updateRouteUpdates := make(map[string]lib.RouteUpdate)
			for prefix, route := range system.RoutingTable {
				path := append([]int{asn}, route.Path...)
				pathString := strings.Trim(strings.ReplaceAll(fmt.Sprint(path), " ", ","), "[]")
				source := ""
				if route.Src == "HIJACK" || route.Src == "PATH-FORGERY" {
					source = ";" + route.Src
				}
				fullAdvertisement[prefix] = fmt.Sprintf("%s;%d%s", pathString, route.LocalPref, source)
				fullRouteUpdates[prefix] = lib.RouteUpdate{
					Path: path, SecurePath: cloneSecurePath(route.SecurePath),
					LocalPref: route.LocalPref, Src: route.Src,
				}
				if route.IsNewRoute {
					updateAdvertisement[prefix] = fullAdvertisement[prefix]
					updateRouteUpdates[prefix] = fullRouteUpdates[prefix]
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
				newPacket := CreatePacket(asn, lib.Network[peerASN].RID, lib.AdvertisePacket)
				var selectedAdvertisement map[string]string
				var selectedRouteUpdates map[string]lib.RouteUpdate
				if peer.IsFreshConnection {
					selectedAdvertisement = fullAdvertisement
					selectedRouteUpdates = fullRouteUpdates
					peer.IsFreshConnection = false
				} else {
					selectedAdvertisement = updateAdvertisement
					selectedRouteUpdates = updateRouteUpdates
				}
				newPacket.Contents = make(map[string]string, len(selectedAdvertisement))
				newPacket.RouteUpdates = make(map[string]lib.RouteUpdate, len(selectedRouteUpdates))
				for prefix, routeUpdate := range selectedRouteUpdates {
					routeUpdate = cloneRouteUpdate(routeUpdate)
					if lib.BGPSecEnabled && ownerCertificates[asn] != nil {
						segment, err := pki.SignBGPsecSegment(ownerCertificates[asn], prefix,
							routeUpdate.SecurePath, asn, peerASN)
						if err != nil {
							LogAdd(fmt.Sprintf("[BGPSec] UPDATE signing failed: AS%d -> AS%d %s: %v",
								asn, peerASN, prefix, err), 2)
							continue
						}
						routeUpdate.SecurePath = append(routeUpdate.SecurePath, segment)
						LogAdd(fmt.Sprintf("[BGPSec] AS%d signed BGPsec_PATH for %s to AS%d",
							asn, prefix, peerASN), 4)
					}
					if lib.BGPSecEnabled && len(routeUpdate.SecurePath) > 0 {
						signatureLines := make([]string, len(routeUpdate.SecurePath))
						for i, segment := range routeUpdate.SecurePath {
							signatureLines[i] = fmt.Sprintf("\t\t\t\tAS%d -> AS%d signature: %s",
								segment.SignerASN, segment.ReceiverASN, shortBGPsecSignature(segment.Signature))
						}
						LogAdd(fmt.Sprintf("[BGPSec] Stored signatures for %s in UPDATE AS%d -> AS%d:\n  %s",
							prefix, asn, peerASN, strings.Join(signatureLines, "\n  ")), 4)
					}
					newPacket.Contents[prefix] = selectedAdvertisement[prefix]
					newPacket.RouteUpdates[prefix] = routeUpdate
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

func cloneRouteUpdate(update lib.RouteUpdate) lib.RouteUpdate {
	update.Path = append([]int(nil), update.Path...)
	update.SecurePath = cloneSecurePath(update.SecurePath)
	return update
}

func shortBGPsecSignature(signature []byte) string {
	const previewBytes = 8
	if len(signature) > previewBytes {
		return hex.EncodeToString(signature[:previewBytes]) + "..."
	}
	return hex.EncodeToString(signature)
}
