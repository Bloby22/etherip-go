package etherip

import (
	"fmt"
	"net"

	"github.com/Bloby22/etherip/internal/ethernet"
	"github.com/Bloby22/etherip/internal/ethertype"
	"github.com/Bloby22/etherip/internal/mac"
	"github.com/Bloby22/etherip/internal/validate"
)

// Common EtherType values.
const (
	EtherTypeIPv4 = ethernet.EtherTypeIPv4
	EtherTypeARP  = ethernet.EtherTypeARP
	EtherTypeVLAN = ethernet.EtherTypeVLAN // IEEE 802.1Q
	EtherTypeIPv6 = ethernet.EtherTypeIPv6
	EtherTypeQinQ = ethernet.EtherTypeQinQ // IEEE 802.1ad provider bridging
	EtherTypeLLDP = ethernet.EtherTypeLLDP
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
	// VLAN is the 802.1Q tag, or nil for untagged frames. Only the
	// outermost tag is parsed; a second tag (QinQ) appears as
	// EtherType == EtherTypeVLAN in the inner type.
	VLAN    *VLAN
	Dst     net.HardwareAddr
	Src     net.HardwareAddr
	Payload []byte
	// Raw is the complete frame as passed to ParseFrame.
	Raw []byte
	// EtherType is the type of Payload. For VLAN-tagged frames this is
	// the inner EtherType, and VLAN is non-nil.
	EtherType uint16
}

// ParseFrame parses an Ethernet frame header: destination and source MAC
// addresses, EtherType, and an 802.1Q VLAN tag when present. Note that
// type/length values below 0x0600 denote IEEE 802.3 length fields; they
// are reported as-is in EtherType.
func ParseFrame(frame []byte) (Frame, error) {
	h, err := ethernet.ParseHeader(frame)
	if err != nil {
		return Frame{}, mapErr(err)
	}
	f := Frame{
		Dst:       h.Dst,
		Src:       h.Src,
		EtherType: h.EtherType,
		Payload:   frame[h.PayloadOffset:],
		Raw:       frame,
	}
	if h.VLAN != nil {
		f.VLAN = &VLAN{
			PCP:       h.VLAN.PCP,
			DEI:       h.VLAN.DEI,
			VID:       h.VLAN.VID,
			EtherType: h.VLAN.EtherType,
		}
	}
	return f, nil
}

// IsBroadcast reports whether the destination is the broadcast address.
func (f Frame) IsBroadcast() bool { return ethernet.IsBroadcast(f.Dst) }

// IsMulticast reports whether the destination is a multicast address
// (least significant bit of the first octet set, excluding broadcast).
func (f Frame) IsMulticast() bool { return ethernet.IsMulticast(f.Dst) }

// IsUnicast reports whether the destination is an individual (unicast)
// address.
func (f Frame) IsUnicast() bool { return mac.IsUnicast(f.Dst) }

// EtherTypeName returns a short name for EtherType ("IPv4", "ARP", ...),
// "802.3 length" when the field is an IEEE 802.3 length, or the empty
// string when the type is not known.
func (f Frame) EtherTypeName() string { return ethertype.Name(f.EtherType) }

// EtherTypeName returns a short name for an EtherType value, or the
// empty string when it is not known. See Frame.EtherTypeName.
func EtherTypeName(etherType uint16) string { return ethertype.Name(etherType) }

func (f Frame) String() string {
	typ := fmt.Sprintf("0x%04x", f.EtherType)
	if name := f.EtherTypeName(); name != "" {
		typ += " (" + name + ")"
	}
	if f.VLAN != nil {
		return fmt.Sprintf("%s -> %s vlan=%d ethertype=%s payload=%d bytes",
			f.Src, f.Dst, f.VLAN.VID, typ, len(f.Payload))
	}
	return fmt.Sprintf("%s -> %s ethertype=%s payload=%d bytes",
		f.Src, f.Dst, typ, len(f.Payload))
}

// BuildFrame constructs an untagged Ethernet frame (without FCS) ready
// to be encapsulated with Marshal.
func BuildFrame(dst, src net.HardwareAddr, etherType uint16, payload []byte) ([]byte, error) {
	if err := validate.MAC(dst); err != nil {
		return nil, mapErr(err)
	}
	if err := validate.MAC(src); err != nil {
		return nil, mapErr(err)
	}
	frame, err := ethernet.Build(dst, src, etherType, payload)
	if err != nil {
		return nil, mapErr(err)
	}
	return frame, nil
}

// BuildVLANFrame constructs an 802.1Q-tagged Ethernet frame (without
// FCS). vlan.EtherType is the inner EtherType of payload.
func BuildVLANFrame(dst, src net.HardwareAddr, vlan VLAN, payload []byte) ([]byte, error) {
	if err := validate.MAC(dst); err != nil {
		return nil, mapErr(err)
	}
	if err := validate.MAC(src); err != nil {
		return nil, mapErr(err)
	}
	if err := validate.VLAN(vlan.PCP, vlan.VID); err != nil {
		return nil, mapErr(err)
	}
	frame, err := ethernet.BuildVLAN(dst, src, ethernet.Tag{
		PCP:       vlan.PCP,
		DEI:       vlan.DEI,
		VID:       vlan.VID,
		EtherType: vlan.EtherType,
	}, payload)
	if err != nil {
		return nil, mapErr(err)
	}
	return frame, nil
}
