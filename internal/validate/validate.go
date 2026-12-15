// Package validate holds the strict input checks for EtherIP
// packets and the Ethernet frames they carry: header version and
// reserved bits (RFC 3378), minimum frame and packet lengths, MAC
// address length, and VLAN field ranges. It is internal: callers use
// pkg/etherip, which maps these errors onto its exported sentinel
// errors.
package validate

import (
	"errors"
	"net"

	"github.com/Bloby22/etherip/internal/ethernet"
	"github.com/Bloby22/etherip/internal/wire"
)

var (
	// ErrTooShort is returned when a packet is shorter than the
	// EtherIP header plus a minimum Ethernet frame.
	ErrTooShort = errors.New("validate: packet too short")
	// ErrInvalidVersion is returned when the header version is not 3.
	ErrInvalidVersion = errors.New("validate: invalid version")
	// ErrReservedBits is returned when reserved header bits are non-zero.
	ErrReservedBits = errors.New("validate: reserved bits must be zero")
	// ErrFrameTooShort is returned when an Ethernet frame is shorter
	// than ethernet.HeaderLen.
	ErrFrameTooShort = errors.New("validate: ethernet frame too short")
	// ErrInvalidMAC is returned when a MAC address is not
	// ethernet.MACLen bytes.
	ErrInvalidMAC = errors.New("validate: MAC address must be 6 bytes")
	// ErrInvalidVLAN is returned for out-of-range VLAN fields.
	ErrInvalidVLAN = errors.New("validate: invalid VLAN tag")
)

// Header checks the EtherIP header at the start of data: version
// must be 3 and the reserved bits must be zero.
func Header(data []byte) error {
	if err := wire.Decode(data); err != nil {
		switch {
		case errors.Is(err, wire.ErrInvalidVersion):
			return ErrInvalidVersion
		case errors.Is(err, wire.ErrReservedBits):
			return ErrReservedBits
		default:
			return ErrTooShort
		}
	}
	return nil
}

// Frame checks that frame is at least a minimum Ethernet frame
// (destination MAC + source MAC + EtherType).
func Frame(frame []byte) error {
	if len(frame) < ethernet.HeaderLen {
		return ErrFrameTooShort
	}
	return nil
}

// Packet checks a complete EtherIP packet: total length, then the
// header version and reserved bits.
func Packet(data []byte) error {
	if len(data) < wire.HeaderLen+ethernet.HeaderLen {
		return ErrTooShort
	}
	return Header(data)
}

// MAC checks that mac is a 6-byte MAC address.
func MAC(mac net.HardwareAddr) error {
	if len(mac) != ethernet.MACLen {
		return ErrInvalidMAC
	}
	return nil
}

// VLAN checks that the VLAN fields are in range: PCP is 3 bits and
// VID is 12 bits.
func VLAN(pcp uint8, vid uint16) error {
	if pcp > ethernet.MaxPCP || vid > ethernet.MaxVID {
		return ErrInvalidVLAN
	}
	return nil
}
