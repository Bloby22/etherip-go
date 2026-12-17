// Package ethernet provides Ethernet frame primitives used by
// pkg/etherip: MAC address handling, frame header parsing (including
// IEEE 802.1Q VLAN tags), and frame construction. It is internal:
// callers use pkg/etherip, which maps these errors onto its exported
// sentinel errors.
package ethernet

import (
	"bytes"
	"errors"
	"net"
)

// Frame layout constants, in bytes.
const (
	// MACLen is the length of a MAC address.
	MACLen = 6
	// HeaderLen is the length of an untagged Ethernet header:
	// destination MAC (6) + source MAC (6) + EtherType (2).
	HeaderLen = 14
	// VLANTagLen is the length of an 802.1Q tag: TPID (2) + TCI (2);
	// the inner EtherType follows it.
	VLANTagLen = 4
	// VLANHeaderLen is the length of a VLAN-tagged Ethernet header.
	VLANHeaderLen = HeaderLen + VLANTagLen
)

// VLAN field limits.
const (
	// MaxPCP is the maximum Priority Code Point (3 bits).
	MaxPCP = 7
	// MaxVID is the maximum VLAN identifier (12 bits).
	MaxVID = 4095
)

// Common EtherType values.
const (
	EtherTypeIPv4 = 0x0800
	EtherTypeARP  = 0x0806
	EtherTypeVLAN = 0x8100 // IEEE 802.1Q
	EtherTypeIPv6 = 0x86dd
	EtherTypeQinQ = 0x88a8 // IEEE 802.1ad provider bridging
	EtherTypeLLDP = 0x88cc
)

var (
	// ErrFrameTooShort is returned when a frame is shorter than HeaderLen.
	ErrFrameTooShort = errors.New("ethernet: frame too short")
	// ErrTruncatedVLAN is returned when a frame claims an 802.1Q VLAN
	// tag but is too short to contain it.
	ErrTruncatedVLAN = errors.New("ethernet: truncated 802.1Q VLAN tag")
	// ErrInvalidMAC is returned when a MAC address is not MACLen bytes.
	ErrInvalidMAC = errors.New("ethernet: MAC address must be 6 bytes")
	// ErrInvalidVLAN is returned for out-of-range VLAN fields.
	ErrInvalidVLAN = errors.New("ethernet: invalid VLAN tag")
)

// Broadcast is the Ethernet broadcast address.
var Broadcast = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// IsBroadcast reports whether mac is the broadcast address.
func IsBroadcast(mac net.HardwareAddr) bool {
	return len(mac) == MACLen && bytes.Equal(mac, Broadcast)
}

// IsMulticast reports whether mac is a multicast address (least
// significant bit of the first octet set, excluding broadcast).
func IsMulticast(mac net.HardwareAddr) bool {
	return len(mac) == MACLen && mac[0]&0x01 != 0 && !IsBroadcast(mac)
}

// Tag is a parsed IEEE 802.1Q VLAN tag.
type Tag struct {
	// PCP is the Priority Code Point (3 bits, 0-7).
	PCP uint8
	// DEI is the Drop Eligible Indicator.
	DEI bool
	// VID is the VLAN identifier (12 bits, 0-4095).
	VID uint16
	// EtherType is the EtherType of the encapsulated payload, i.e. the
	// type field that follows the tag.
	EtherType uint16
}

// TCI encodes the tag control information (PCP, DEI, VID) as it
// appears on the wire. EtherType is not part of the TCI.
func (t Tag) TCI() uint16 {
	tci := uint16(t.PCP)<<13 | t.VID&MaxVID
	if t.DEI {
		tci |= 1 << 12
	}
	return tci
}

// ParseTCI decodes tag control information into PCP, DEI, and VID.
// The returned Tag has no EtherType; the caller fills it from the
// type field that follows the tag.
func ParseTCI(tci uint16) Tag {
	return Tag{
		PCP: uint8(tci >> 13),
		DEI: tci&(1<<12) != 0,
		VID: tci & MaxVID,
	}
}

// Header is a parsed Ethernet frame header. Dst and Src reference the
// input slice.
type Header struct {
	// VLAN is the outermost 802.1Q tag, or nil for untagged frames.
	VLAN *Tag
	Dst  net.HardwareAddr
	Src  net.HardwareAddr
	// PayloadOffset is where the payload starts in the frame:
	// HeaderLen, or VLANHeaderLen for tagged frames.
	PayloadOffset int
	// EtherType is the type of the payload. For VLAN-tagged frames
	// this is the inner EtherType, and VLAN is non-nil.
	EtherType uint16
}

// ParseHeader parses an Ethernet frame header: destination and source
// MAC addresses, EtherType, and an 802.1Q VLAN tag when present. Note
// that type/length values below 0x0600 denote IEEE 802.3 length
// fields; they are reported as-is in EtherType.
func ParseHeader(frame []byte) (Header, error) {
	if len(frame) < HeaderLen {
		return Header{}, ErrFrameTooShort
	}
	h := Header{
		Dst:           net.HardwareAddr(frame[0:6]),
		Src:           net.HardwareAddr(frame[6:12]),
		PayloadOffset: HeaderLen,
	}
	etherType := uint16(frame[12])<<8 | uint16(frame[13])
	if etherType != EtherTypeVLAN && etherType != EtherTypeQinQ {
		h.EtherType = etherType
		return h, nil
	}
	// Tagged: TPID (the EtherType just read), TCI, inner EtherType.
	if len(frame) < VLANHeaderLen {
		return Header{}, ErrTruncatedVLAN
	}
	tag := ParseTCI(uint16(frame[14])<<8 | uint16(frame[15]))
	tag.EtherType = uint16(frame[16])<<8 | uint16(frame[17])
	h.VLAN = &tag
	h.EtherType = tag.EtherType
	h.PayloadOffset = VLANHeaderLen
	return h, nil
}

// Build constructs an untagged Ethernet frame (without FCS).
func Build(dst, src net.HardwareAddr, etherType uint16, payload []byte) ([]byte, error) {
	if len(dst) != MACLen || len(src) != MACLen {
		return nil, ErrInvalidMAC
	}
	frame := make([]byte, HeaderLen+len(payload))
	copy(frame[0:6], dst)
	copy(frame[6:12], src)
	frame[12] = byte(etherType >> 8)
	frame[13] = byte(etherType)
	copy(frame[HeaderLen:], payload)
	return frame, nil
}

// BuildVLAN constructs an 802.1Q-tagged Ethernet frame (without FCS).
// tag.EtherType is the inner EtherType of payload.
func BuildVLAN(dst, src net.HardwareAddr, tag Tag, payload []byte) ([]byte, error) {
	if len(dst) != MACLen || len(src) != MACLen {
		return nil, ErrInvalidMAC
	}
	if tag.PCP > MaxPCP || tag.VID > MaxVID {
		return nil, ErrInvalidVLAN
	}
	frame := make([]byte, VLANHeaderLen+len(payload))
	copy(frame[0:6], dst)
	copy(frame[6:12], src)
	frame[12] = byte(EtherTypeVLAN >> 8)
	frame[13] = byte(EtherTypeVLAN & 0xff)
	tci := tag.TCI()
	frame[14] = byte(tci >> 8)
	frame[15] = byte(tci)
	frame[16] = byte(tag.EtherType >> 8)
	frame[17] = byte(tag.EtherType)
	copy(frame[VLANHeaderLen:], payload)
	return frame, nil
}
