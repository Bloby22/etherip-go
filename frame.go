package etherip

import (
	"bytes"
	"fmt"
	"net"
)

// Common EtherType values.
const (
	EtherTypeIPv4  = 0x0800
	EtherTypeARP   = 0x0806
	EtherTypeVLAN  = 0x8100 // IEEE 802.1Q
	EtherTypeIPv6  = 0x86dd
	EtherTypeQinQ  = 0x88a8 // IEEE 802.1ad provider bridging
	EtherTypeLLDP  = 0x88cc
	macLen         = 6
	vlanTagLen     = 4 // TPID (2) + TCI (2); inner EtherType follows
	ethHeaderLen   = 14
	vlanHeaderLen  = ethHeaderLen + vlanTagLen
	broadcastFirst = 0xff
)

// VLAN is a parsed IEEE 802.1Q tag.
type VLAN struct {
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

// Frame is a parsed Ethernet frame (without FCS) as carried by EtherIP.
// Payload and Raw reference the input slice; copy them if they must
// outlive it.
type Frame struct {
	Dst net.HardwareAddr
	Src net.HardwareAddr
	// EtherType is the type of Payload. For VLAN-tagged frames this is
	// the inner EtherType, and VLAN is non-nil.
	EtherType uint16
	// VLAN is the 802.1Q tag, or nil for untagged frames. Only the
	// outermost tag is parsed; a second tag (QinQ) appears as
	// EtherType == EtherTypeVLAN in the inner type.
	VLAN    *VLAN
	Payload []byte
	// Raw is the complete frame as passed to ParseFrame.
	Raw []byte
}

// ParseFrame parses an Ethernet frame header: destination and source MAC
// addresses, EtherType, and an 802.1Q VLAN tag when present. Note that
// type/length values below 0x0600 denote IEEE 802.3 length fields; they
// are reported as-is in EtherType.
func ParseFrame(frame []byte) (Frame, error) {
	if len(frame) < MinFrameLen {
		return Frame{}, ErrFrameTooShort
	}
	f := Frame{
		Dst: net.HardwareAddr(frame[0:6]),
		Src: net.HardwareAddr(frame[6:12]),
		Raw: frame,
	}
	etherType := uint16(frame[12])<<8 | uint16(frame[13])
	if etherType != EtherTypeVLAN && etherType != EtherTypeQinQ {
		f.EtherType = etherType
		f.Payload = frame[ethHeaderLen:]
		return f, nil
	}
	// Tagged: TPID (the EtherType just read), TCI, inner EtherType.
	if len(frame) < vlanHeaderLen {
		return Frame{}, ErrTruncatedVLAN
	}
	tci := uint16(frame[14])<<8 | uint16(frame[15])
	inner := uint16(frame[16])<<8 | uint16(frame[17])
	f.VLAN = &VLAN{
		PCP:       uint8(tci >> 13),
		DEI:       tci&(1<<12) != 0,
		VID:       tci & 0x0fff,
		EtherType: inner,
	}
	f.EtherType = inner
	f.Payload = frame[vlanHeaderLen:]
	return f, nil
}

// IsBroadcast reports whether the destination is the broadcast address.
func (f Frame) IsBroadcast() bool {
	return len(f.Dst) == macLen && bytes.Equal(f.Dst, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
}

// IsMulticast reports whether the destination is a multicast address
// (least significant bit of the first octet set, excluding broadcast).
func (f Frame) IsMulticast() bool {
	return len(f.Dst) == macLen && f.Dst[0]&0x01 != 0 && !f.IsBroadcast()
}

func (f Frame) String() string {
	if f.VLAN != nil {
		return fmt.Sprintf("%s -> %s vlan=%d ethertype=0x%04x payload=%d bytes",
			f.Src, f.Dst, f.VLAN.VID, f.EtherType, len(f.Payload))
	}
	return fmt.Sprintf("%s -> %s ethertype=0x%04x payload=%d bytes",
		f.Src, f.Dst, f.EtherType, len(f.Payload))
}

// BuildFrame constructs an untagged Ethernet frame (without FCS) ready
// to be encapsulated with Marshal.
func BuildFrame(dst, src net.HardwareAddr, etherType uint16, payload []byte) ([]byte, error) {
	if len(dst) != macLen || len(src) != macLen {
		return nil, ErrInvalidMAC
	}
	frame := make([]byte, ethHeaderLen+len(payload))
	copy(frame[0:6], dst)
	copy(frame[6:12], src)
	frame[12] = byte(etherType >> 8)
	frame[13] = byte(etherType)
	copy(frame[ethHeaderLen:], payload)
	return frame, nil
}

// BuildVLANFrame constructs an 802.1Q-tagged Ethernet frame (without
// FCS). vlan.EtherType is the inner EtherType of payload.
func BuildVLANFrame(dst, src net.HardwareAddr, vlan VLAN, payload []byte) ([]byte, error) {
	if len(dst) != macLen || len(src) != macLen {
		return nil, ErrInvalidMAC
	}
	if vlan.PCP > 7 || vlan.VID > 4095 {
		return nil, ErrInvalidVLAN
	}
	frame := make([]byte, vlanHeaderLen+len(payload))
	copy(frame[0:6], dst)
	copy(frame[6:12], src)
	frame[12] = byte(EtherTypeVLAN >> 8)
	frame[13] = byte(EtherTypeVLAN & 0xff)
	tci := uint16(vlan.PCP)<<13 | vlan.VID
	if vlan.DEI {
		tci |= 1 << 12
	}
	frame[14] = byte(tci >> 8)
	frame[15] = byte(tci)
	frame[16] = byte(vlan.EtherType >> 8)
	frame[17] = byte(vlan.EtherType)
	copy(frame[vlanHeaderLen:], payload)
	return frame, nil
}
