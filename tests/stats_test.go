package etherip_test

import (
	"net"
	"testing"

	"github.com/Bloby22/etherip/pkg/etherip"
)

func TestStats(t *testing.T) {
	frame, err := etherip.BuildFrame(net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}, net.HardwareAddr{0xbb, 0, 0, 0, 0, 2}, etherip.EtherTypeIPv4, []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	var s etherip.Stats
	packet, err := s.EncapsulateCounted(frame)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DecapsulateCounted(packet); err != nil {
		t.Fatal(err)
	}
	if s.Encapsulated.Load() != 1 || s.Decapsulated.Load() != 1 || s.Errors.Load() != 0 {
		t.Fatalf("bad stats: %+v", &s)
	}
}
