package etherip_test

import (
	"net"
	"strings"
	"testing"

	"github.com/Bloby22/etherip/pkg/etherip"
)

func TestEtherTypeName(t *testing.T) {
	if got := etherip.EtherTypeName(etherip.EtherTypeIPv6); got != "IPv6" {
		t.Errorf("EtherTypeName(IPv6) = %q", got)
	}
	if got := etherip.EtherTypeName(0x1234 + 0x7000); got != "" {
		t.Errorf("unknown type named %q", got)
	}

	f, err := etherip.ParseFrame(testFrame(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := f.EtherTypeName(); got != "IPv4" {
		t.Errorf("Frame.EtherTypeName() = %q", got)
	}
	if s := f.String(); !strings.Contains(s, "0x0800 (IPv4)") {
		t.Errorf("String() = %q, want EtherType name", s)
	}
}

func TestFrameLengthField(t *testing.T) {
	frame, err := etherip.BuildFrame(dstMAC, srcMAC, 46, make([]byte, 46))
	if err != nil {
		t.Fatal(err)
	}
	f, err := etherip.ParseFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.EtherTypeName(); got != "802.3 length" {
		t.Errorf("EtherTypeName() = %q", got)
	}
}

func TestFrameIsUnicast(t *testing.T) {
	tests := []struct {
		dst  net.HardwareAddr
		want bool
	}{
		{dstMAC, true},
		{net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x01}, false},
		{net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, false},
	}
	for _, tt := range tests {
		frame, err := etherip.BuildFrame(tt.dst, srcMAC, etherip.EtherTypeIPv4, nil)
		if err != nil {
			t.Fatal(err)
		}
		f, err := etherip.ParseFrame(frame)
		if err != nil {
			t.Fatal(err)
		}
		if got := f.IsUnicast(); got != tt.want {
			t.Errorf("IsUnicast(%s) = %v, want %v", tt.dst, got, tt.want)
		}
	}
}
