package util

import (
	"bgpsim/lib"
	"testing"
)

func TestAS6PeersWithAS5(t *testing.T) {
	InitSim()

	if _, ok := lib.Network[6].Peers[5]; !ok {
		t.Fatal("AS6 should peer with AS5")
	}
	if _, ok := lib.Network[5].Peers[6]; !ok {
		t.Fatal("AS5 should peer with AS6")
	}
	if _, ok := lib.Network[6].Peers[4]; ok {
		t.Fatal("AS6 should no longer peer directly with AS4")
	}
	if lib.Network[6].PKIEnabled || pki.RPKI != nil || lib.ROVEnabled {
		t.Fatal("default network should start without RPKI")
	}

	BGPEstablish()
	BGPAdvertise()
	pkt := SendPacket(4, "192.168.3.0/24")
	if pkt.Dropped || pkt.Hops[len(pkt.Hops)-1] != 6 {
		t.Fatalf("packet to AS6 prefix: dropped=%t hops=%v reason=%q",
			pkt.Dropped, pkt.Hops, pkt.Reason)
	}
}

/* TODO: This test contained BGPSend and that function needs to be replaced with a packet processing test
func TestRejectedROAUpdateIsNotInstalled(t *testing.T) {
	InitSim()
	if !EnablePKI(6) {
		t.Fatal("EnablePKI(6) failed")
	}
	if pki.RPKI == nil || !lib.ROVEnabled || !lib.Network[6].PKIEnabled ||
		len(pki.RPKI.ROAs()) != len(lib.Network[6].Prefixes) {
		t.Fatal("enrollment did not enable ROV and publish AS6's ROAs")
	}
	BGPEstablish()

	fake := lib.Route{
		Prefix: "192.168.3.0/24", Path: []int{}, NextHop: 4,
		LocalPref: 100, Valid: true, OriginAS: 4, Src: "HIJACK",
	}
	if BGPSend(4, 2, fake) {
		t.Fatal("ROA-invalid update was accepted")
	}
	if ri := FindRoute(2, fake.Prefix); ri >= 0 {
		t.Fatalf("ROA-invalid route was installed at AS2: %+v", lib.Network[2].Routes[ri])
	}
	foundRejected := false
	for _, route := range lib.Network[2].Routes {
		if !route.Valid && route.ROAInvalid &&
			route.Prefix == fake.Prefix && route.OriginAS == fake.OriginAS {
			foundRejected = true
			break
		}
	}
	if !foundRejected {
		t.Fatal("ROA-invalid update was not recorded for routing-table display")
	}
}
*/

func TestHijackOfROAProtectedPrefixIsRejectedForLegacyOrigin(t *testing.T) {
	InitSim()
	if !EnablePKI(4) {
		t.Fatal("EnablePKI(4) failed")
	}
	BGPEstablish()

	SimHijack(1, "192.168.2.0/24")

	routeIndex := FindRoute(2, "192.168.2.0/24")
	if routeIndex < 0 {
		t.Fatal("legitimate route from AS4 was not propagated to AS2")
	}
	if got := lib.Network[2].Routes[routeIndex].OriginAS; got != 4 {
		t.Fatalf("AS2 selected origin AS%d, want protected origin AS4", got)
	}
	if routeIndex := FindRoute(3, "192.168.2.0/24"); routeIndex >= 0 &&
		lib.Network[3].Routes[routeIndex].OriginAS == 1 {
		t.Fatal("AS3 installed the ROA-invalid hijack from legacy AS1")
	}
}

func TestHijackOfUncoveredSubnetPropagates(t *testing.T) {
	InitSim()
	BGPEstablish()

	SimHijack(1, "192.168.0.17/24")

	const wantPrefix = "192.168.0.0/24"
	for _, asn := range lib.SystemDisplayOrder {
		routeIndex := FindRoute(asn, wantPrefix)
		if routeIndex < 0 {
			t.Errorf("AS%d did not receive hijack route %s", asn, wantPrefix)
			continue
		}
		if got := lib.Network[asn].Routes[routeIndex].OriginAS; got != 1 {
			t.Errorf("AS%d route origin = AS%d, want AS1", asn, got)
		}
	}
}

func TestAS2HijackRedirectsPacketTrafficFromAS3(t *testing.T) {
	InitSim()
	BGPEstablish()
	BGPAdvertise()

	const prefix = "203.0.113.0/24"
	SimHijack(2, prefix)

	for _, asn := range []int{1, 3} {
		routeIndex := FindRoute(asn, prefix)
		if routeIndex < 0 {
			t.Fatalf("AS%d did not install the hijack route", asn)
		}
		route := lib.Network[asn].Routes[routeIndex]
		if route.Src != "HIJACK" || route.OriginAS != 2 {
			t.Fatalf("AS%d selected route %+v, want hijack from AS2", asn, route)
		}
	}

	localRouteIndex := FindRoute(5, prefix)
	if localRouteIndex < 0 {
		t.Fatal("AS5 lost its local route")
	}
	localRoute := lib.Network[5].Routes[localRouteIndex]
	if localRoute.Src != "LOCAL" || localRoute.OriginAS != 5 {
		t.Fatalf("AS5 should retain its local route, got %+v", localRoute)
	}

	pkt := SendPacket(3, prefix)
	if !pkt.Dropped || pkt.Hops[len(pkt.Hops)-1] != 2 ||
		pkt.Reason != "Captured by hijacker AS2 (prefix not legitimately owned)" {
		t.Fatalf("packet was not captured at AS2: dropped=%t hops=%v reason=%q",
			pkt.Dropped, pkt.Hops, pkt.Reason)
	}
}

func TestEnrollingVictimWithdrawsExistingHijack(t *testing.T) {
	InitSim()
	BGPEstablish()
	BGPAdvertise()

	const prefix = "203.0.113.0/24"
	SimHijack(2, prefix)
	if routeIndex := FindRoute(3, prefix); routeIndex < 0 ||
		lib.Network[3].Routes[routeIndex].OriginAS != 2 {
		t.Fatal("expected AS3 to install the unprotected hijack before RPKI enrollment")
	}

	if !EnablePKI(5) {
		t.Fatal("EnablePKI(5) failed")
	}
	BGPAdvertise()

	for _, asn := range lib.SystemDisplayOrder {
		routeIndex := FindRoute(asn, prefix)
		if routeIndex < 0 {
			t.Errorf("AS%d has no route after AS5 enrolled", asn)
			continue
		}
		route := lib.Network[asn].Routes[routeIndex]
		if route.OriginAS != 5 || route.Src == "HIJACK" {
			t.Errorf("AS%d retained route %+v after AS5's ROA was published", asn, route)
		}
	}
	pkt := SendPacket(3, prefix)
	if pkt.Dropped || pkt.Hops[len(pkt.Hops)-1] != 5 {
		t.Fatalf("packet did not reach AS5 after RPKI enrollment: dropped=%t hops=%v reason=%q",
			pkt.Dropped, pkt.Hops, pkt.Reason)
	}
}

func TestRejectedHijackIsListedAlongsideValidRoute(t *testing.T) {
	InitSim()
	if !EnablePKI(5) {
		t.Fatal("EnablePKI(5) failed")
	}
	BGPEstablish()
	BGPAdvertise()

	const prefix = "203.0.113.0/24"
	SimHijack(2, prefix)

	activeIndex := FindRoute(1, prefix)
	if activeIndex < 0 || lib.Network[1].Routes[activeIndex].OriginAS != 5 {
		t.Fatal("AS1 should retain AS5's valid route")
	}
	for _, route := range lib.Network[1].Routes {
		if !route.Valid && route.ROAInvalid &&
			route.Prefix == prefix && route.OriginAS == 2 {
			return
		}
	}
	t.Fatal("AS1 routing table did not retain the rejected AS2 hijack entry")
}
