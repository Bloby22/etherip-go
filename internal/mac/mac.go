// Package mac classifies 48-bit Ethernet MAC addresses by the flag bits
// in their first octet. It is internal: callers use pkg/etherip, which
// exposes the results through Frame. Broadcast and multicast checks
// live in package ethernet.
package mac

import "net"

// Len is the length of a MAC address in bytes.
const Len = 6

// Flag bits of the first octet.
const (
	groupBit = 0x01 // I/G: set for group (multicast/broadcast) addresses
	localBit = 0x02 // U/L: set for locally administered addresses
)

// IsZero reports whether m is the all-zero address.
func IsZero(m net.HardwareAddr) bool {
	if len(m) != Len {
		return false
	}
	for _, b := range m {
		if b != 0 {
			return false
		}
	}
	return true
}

// IsUnicast reports whether m is an individual (unicast) address, i.e.
// the group bit is clear. It is false for malformed addresses.
func IsUnicast(m net.HardwareAddr) bool {
	return len(m) == Len && m[0]&groupBit == 0
}

// IsLocal reports whether m is locally administered (the U/L bit is
// set) as opposed to a globally unique, manufacturer-assigned address.
func IsLocal(m net.HardwareAddr) bool {
	return len(m) == Len && m[0]&localBit != 0
}

// OUI returns the 3-byte organizationally unique identifier of m. The
// second result is false if m is not a 6-byte address. The flag bits of
// the first octet are returned unchanged.
func OUI(m net.HardwareAddr) ([3]byte, bool) {
	var oui [3]byte
	if len(m) != Len {
		return oui, false
	}
	copy(oui[:], m[:3])
	return oui, true
}
