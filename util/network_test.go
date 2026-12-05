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
	if !lib.Network[6].PKIEnabled {
		t.Fatal("AS6 should remain RPKI-enabled")
	}

	BGPEstablish()
	BGPAdvertise()
	pkt := SendPacket(4, "192.168.3.0/24")
	if pkt.Dropped || pkt.Hops[len(pkt.Hops)-1] != 6 {
		t.Fatalf("packet to AS6 prefix: dropped=%t hops=%v reason=%q",
			pkt.Dropped, pkt.Hops, pkt.Reason)
	}
}
