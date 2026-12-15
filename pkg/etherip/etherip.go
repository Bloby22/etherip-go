// Package etherip implements EtherIP (RFC 3378): tunneling Ethernet
// frames inside IP datagrams.
//
// An EtherIP packet is carried as the payload of an IP datagram with IP
// protocol number 97. It consists of a 16-bit header followed by a complete
// Ethernet frame without its frame check sequence (FCS):
//
//	 0                   1
//	 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|Version|       Reserved        |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|        Ethernet frame ...     |
//
// Version is 4 bits and must be 3. Reserved is 12 bits and must be zero.
// The Ethernet frame starts with the destination MAC address; the FCS is
// not carried, because the outer IP datagram already provides integrity
// checking appropriate to the tunnel.
package etherip

import (
	"errors"

	"github.com/Bloby22/etherip/internal/ethernet"
	"github.com/Bloby22/etherip/internal/validate"
	"github.com/Bloby22/etherip/internal/wire"
)

// Protocol is the IP protocol number assigned to EtherIP (RFC 3378).
const Protocol = 97

// Version is the EtherIP version defined by RFC 3378.
const Version = wire.Version

// HeaderLen is the length of the EtherIP header in bytes.
const HeaderLen = wire.HeaderLen

// MinFrameLen is the minimum length of an Ethernet frame carried by
// EtherIP: destination MAC (6) + source MAC (6) + EtherType (2).
const MinFrameLen = ethernet.HeaderLen

var (
	// ErrTooShort is returned when a packet is shorter than the header
	// plus a minimum Ethernet frame.
	ErrTooShort = errors.New("etherip: packet too short")
	// ErrInvalidVersion is returned when the header version is not 3.
	ErrInvalidVersion = errors.New("etherip: invalid version")
	// ErrReservedBits is returned when reserved header bits are non-zero.
	ErrReservedBits = errors.New("etherip: reserved bits must be zero")
	// ErrFrameTooShort is returned when an Ethernet frame is shorter
	// than MinFrameLen.
	ErrFrameTooShort = errors.New("etherip: ethernet frame too short")
	// ErrTruncatedVLAN is returned when a frame claims an 802.1Q VLAN
	// tag but is too short to contain it.
	ErrTruncatedVLAN = errors.New("etherip: truncated 802.1Q VLAN tag")
	// ErrInvalidMAC is returned when a MAC address is not 6 bytes.
	ErrInvalidMAC = errors.New("etherip: MAC address must be 6 bytes")
	// ErrInvalidVLAN is returned for out-of-range VLAN fields.
	ErrInvalidVLAN = errors.New("etherip: invalid VLAN tag")
)

// Packet is a decoded EtherIP packet: the Ethernet frame it carries,
// without FCS. Frame is owned by the Packet; mutating it does not affect
// the buffer the packet was decoded from.
type Packet struct {
	Frame []byte
}

// Marshal encodes frame (an Ethernet frame without FCS) as an EtherIP
// packet ready to be used as the payload of an IP protocol 97 datagram.
func Marshal(frame []byte) ([]byte, error) {
	if err := validate.Frame(frame); err != nil {
		return nil, mapErr(err)
	}
	out := make([]byte, HeaderLen+len(frame))
	wire.Encode(out)
	copy(out[HeaderLen:], frame)
	return out, nil
}

// Unmarshal decodes an EtherIP packet, validating the version, the
// reserved bits, and the minimum frame length. The returned Packet owns
// a copy of the frame.
func Unmarshal(data []byte) (Packet, error) {
	if err := validate.Packet(data); err != nil {
		return Packet{}, mapErr(err)
	}
	frame := make([]byte, len(data)-HeaderLen)
	copy(frame, data[HeaderLen:])
	return Packet{Frame: frame}, nil
}

// Encapsulate is an alias for Marshal, named for tunnel code that wraps
// outbound Ethernet frames.
func Encapsulate(frame []byte) ([]byte, error) { return Marshal(frame) }

// Decapsulate unwraps an EtherIP packet and returns the Ethernet frame
// it carries. It is Unmarshal without the Packet wrapper.
func Decapsulate(data []byte) ([]byte, error) {
	p, err := Unmarshal(data)
	if err != nil {
		return nil, err
	}
	return p.Frame, nil
}

// MarshalBinary encodes the packet in EtherIP wire format.
func (p Packet) MarshalBinary() ([]byte, error) { return Marshal(p.Frame) }

// UnmarshalBinary decodes the packet from EtherIP wire format.
func (p *Packet) UnmarshalBinary(data []byte) error {
	decoded, err := Unmarshal(data)
	if err != nil {
		return err
	}
	*p = decoded
	return nil
}

// Ethernet parses the carried frame into its Ethernet header fields.
func (p Packet) Ethernet() (Frame, error) { return ParseFrame(p.Frame) }

// mapErr translates internal sentinel errors onto the exported ones,
// so errors.Is against this package's errors keeps working.
func mapErr(err error) error {
	switch {
	case errors.Is(err, validate.ErrTooShort):
		return ErrTooShort
	case errors.Is(err, validate.ErrInvalidVersion):
		return ErrInvalidVersion
	case errors.Is(err, validate.ErrReservedBits):
		return ErrReservedBits
	case errors.Is(err, validate.ErrFrameTooShort),
		errors.Is(err, ethernet.ErrFrameTooShort):
		return ErrFrameTooShort
	case errors.Is(err, ethernet.ErrTruncatedVLAN):
		return ErrTruncatedVLAN
	case errors.Is(err, validate.ErrInvalidMAC),
		errors.Is(err, ethernet.ErrInvalidMAC):
		return ErrInvalidMAC
	case errors.Is(err, validate.ErrInvalidVLAN),
		errors.Is(err, ethernet.ErrInvalidVLAN):
		return ErrInvalidVLAN
	default:
		return err
	}
}
