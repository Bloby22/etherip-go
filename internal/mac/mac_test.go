package mac

import (
	"net"
	"testing"
)

func hw(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	m, err := net.ParseMAC(s)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestClassify(t *testing.T) {
	tests := []struct {
		mac                  string
		zero, unicast, local bool
	}{
		{"00:00:00:00:00:00", true, true, false},
		{"00:11:22:33:44:55", false, true, false},
		{"02:11:22:33:44:55", false, true, true},
		{"01:00:5e:00:00:01", false, false, false}, // IPv4 multicast
		{"ff:ff:ff:ff:ff:ff", false, false, true},  // broadcast
	}
	for _, tt := range tests {
		m := hw(t, tt.mac)
		if got := IsZero(m); got != tt.zero {
			t.Errorf("IsZero(%s) = %v", tt.mac, got)
		}
		if got := IsUnicast(m); got != tt.unicast {
			t.Errorf("IsUnicast(%s) = %v", tt.mac, got)
		}
		if got := IsLocal(m); got != tt.local {
			t.Errorf("IsLocal(%s) = %v", tt.mac, got)
		}
	}
}

func TestMalformed(t *testing.T) {
	for _, m := range []net.HardwareAddr{nil, {}, {1, 2, 3}, make(net.HardwareAddr, 8)} {
		if IsZero(m) || IsUnicast(m) || IsLocal(m) {
			t.Errorf("malformed %v classified as valid", m)
		}
		if _, ok := OUI(m); ok {
			t.Errorf("OUI(%v) ok", m)
		}
	}
}

func TestOUI(t *testing.T) {
	oui, ok := OUI(hw(t, "00:11:22:33:44:55"))
	if !ok || oui != [3]byte{0x00, 0x11, 0x22} {
		t.Fatalf("OUI = %x, %v", oui, ok)
	}
}
