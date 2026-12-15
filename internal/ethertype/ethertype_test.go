package ethertype

import "testing"

func TestName(t *testing.T) {
	tests := []struct {
		in   uint16
		want string
	}{
		{0x0800, "IPv4"},
		{0x0806, "ARP"},
		{0x86dd, "IPv6"},
		{0x8100, "802.1Q VLAN"},
		{0x88a8, "802.1ad QinQ"},
		{0x88cc, "LLDP"},
		{0x8847, "MPLS unicast"},
		{0x0000, LengthName},
		{1500, LengthName},
		{1501, ""},
		{0x0600, ""},
		{0xffff, ""},
	}
	for _, tt := range tests {
		if got := Name(tt.in); got != tt.want {
			t.Errorf("Name(0x%04x) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		in             uint16
		length, typ, v bool
	}{
		{0, true, false, false},
		{1500, true, false, false},
		{1501, false, false, false}, // undefined range
		{1535, false, false, false},
		{1536, false, true, false},
		{0x8100, false, true, true},
		{0x88a8, false, true, true},
		{0x0800, false, true, false},
	}
	for _, tt := range tests {
		if got := IsLength(tt.in); got != tt.length {
			t.Errorf("IsLength(%d) = %v", tt.in, got)
		}
		if got := IsType(tt.in); got != tt.typ {
			t.Errorf("IsType(%d) = %v", tt.in, got)
		}
		if got := IsVLAN(tt.in); got != tt.v {
			t.Errorf("IsVLAN(%d) = %v", tt.in, got)
		}
	}
}
