package ethertype

import "testing"

func TestName(t *testing.T) {
	tests := []struct {
		want string
		in   uint16
	}{
		{in: 0x0800, want: "IPv4"},
		{in: 0x0806, want: "ARP"},
		{in: 0x86dd, want: "IPv6"},
		{in: 0x8100, want: "802.1Q VLAN"},
		{in: 0x88a8, want: "802.1ad QinQ"},
		{in: 0x88cc, want: "LLDP"},
		{in: 0x8847, want: "MPLS unicast"},
		{in: 0x0000, want: LengthName},
		{in: 1500, want: LengthName},
		{in: 1501, want: ""},
		{in: 0x0600, want: ""},
		{in: 0xffff, want: ""},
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
