// Package ethertype classifies and names the 16-bit type/length field of
// an Ethernet header. It is internal: callers use pkg/etherip, which
// exposes the results through Frame.
package ethertype

import "github.com/Bloby22/etherip/internal/ethernet"

const (
	// MaxLength is the largest value of the field that denotes an
	// IEEE 802.3 payload length (1500).
	MaxLength = 1500
	// MinType is the smallest value of the field that denotes an
	// EtherType (1536 = 0x0600). Values in between are undefined.
	MinType = 0x0600
)

// LengthName is returned by Name for IEEE 802.3 length values.
const LengthName = "802.3 length"

// Additional EtherTypes that are named but not exported as constants.
const (
	rarp          = 0x8035
	mpls          = 0x8847
	mplsMulticast = 0x8848
	pppoeDisc     = 0x8863
	pppoeSession  = 0x8864
	slowProtos    = 0x8809
	ptp           = 0x88f7
)

var names = map[uint16]string{
	ethernet.EtherTypeIPv4: "IPv4",
	ethernet.EtherTypeARP:  "ARP",
	ethernet.EtherTypeVLAN: "802.1Q VLAN",
	ethernet.EtherTypeIPv6: "IPv6",
	ethernet.EtherTypeQinQ: "802.1ad QinQ",
	ethernet.EtherTypeLLDP: "LLDP",
	rarp:                   "RARP",
	mpls:                   "MPLS unicast",
	mplsMulticast:          "MPLS multicast",
	pppoeDisc:              "PPPoE discovery",
	pppoeSession:           "PPPoE session",
	slowProtos:             "Slow protocols",
	ptp:                    "PTP",
}

// IsLength reports whether t is an IEEE 802.3 length field rather than
// an EtherType.
func IsLength(t uint16) bool { return t <= MaxLength }

// IsType reports whether t is an EtherType (not a length field and not
// in the undefined range 1501-1535).
func IsType(t uint16) bool { return t >= MinType }

// IsVLAN reports whether t is a VLAN tag protocol identifier
// (802.1Q or 802.1ad).
func IsVLAN(t uint16) bool {
	return t == ethernet.EtherTypeVLAN || t == ethernet.EtherTypeQinQ
}

// Name returns a short human-readable name for t: the protocol name for
// well-known EtherTypes, LengthName for 802.3 length values, and the
// empty string when t is not known.
func Name(t uint16) string {
	if IsLength(t) {
		return LengthName
	}
	return names[t]
}
