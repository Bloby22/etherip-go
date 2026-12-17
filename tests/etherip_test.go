package etherip_test

import (
	"bytes"
	"errors"
	"net"
	"testing"

	"github.com/Bloby22/etherip/pkg/etherip"
)

var (
	dstMAC = net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	srcMAC = net.HardwareAddr{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb}
)

func testFrame(t *testing.T) []byte {
	t.Helper()
	frame, err := etherip.BuildFrame(dstMAC, srcMAC, etherip.EtherTypeIPv4, []byte("hello etherip"))
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

func TestConstants(t *testing.T) {
	if etherip.Protocol != 97 {
		t.Errorf("etherip.Protocol = %d, want 97", etherip.Protocol)
	}
	if etherip.Version != 3 || etherip.HeaderLen != 2 || etherip.MinFrameLen != 14 {
		t.Errorf("etherip.Version/etherip.HeaderLen/etherip.MinFrameLen = %d/%d/%d", etherip.Version, etherip.HeaderLen, etherip.MinFrameLen)
	}
}

func TestMarshalWireFormat(t *testing.T) {
	frame := testFrame(t)
	pkt, err := etherip.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	// RFC 3378: version 3 in the top nibble, 12 reserved bits zero.
	if pkt[0] != 0x30 || pkt[1] != 0x00 {
		t.Fatalf("header = %02x %02x, want 30 00", pkt[0], pkt[1])
	}
	if !bytes.Equal(pkt[etherip.HeaderLen:], frame) {
		t.Fatal("frame not carried verbatim")
	}
	// Mutating the input must not affect the packet.
	frame[0] ^= 0xff
	if pkt[etherip.HeaderLen] == frame[0] {
		t.Fatal("etherip.Marshal did not copy the frame")
	}
}

func TestRoundTrip(t *testing.T) {
	frame := testFrame(t)
	pkt, err := etherip.Encapsulate(frame)
	if err != nil {
		t.Fatal(err)
	}
	got, err := etherip.Decapsulate(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, frame) {
		t.Fatalf("round trip mismatch:\n got %x\nwant %x", got, frame)
	}
	// etherip.Decapsulate returns a copy.
	pkt[etherip.HeaderLen] ^= 0xff
	if got[0] == pkt[etherip.HeaderLen] {
		t.Fatal("Decapsulate did not copy the frame")
	}
}

func TestPacketBinary(t *testing.T) {
	frame := testFrame(t)
	wire, err := etherip.Packet{Frame: frame}.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var p etherip.Packet
	if err = p.UnmarshalBinary(wire); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p.Frame, frame) {
		t.Fatal("binary round trip mismatch")
	}
	eth, err := p.Ethernet()
	if err != nil {
		t.Fatal(err)
	}
	if eth.EtherType != etherip.EtherTypeIPv4 || string(eth.Payload) != "hello etherip" {
		t.Fatalf("Ethernet() = %+v", eth)
	}
}

func TestMarshalTooShort(t *testing.T) {
	for _, n := range []int{0, 1, 13} {
		if _, err := etherip.Marshal(make([]byte, n)); !errors.Is(err, etherip.ErrFrameTooShort) {
			t.Errorf("etherip.Marshal(%d bytes) err = %v, want etherip.ErrFrameTooShort", n, err)
		}
	}
	if _, err := etherip.Marshal(make([]byte, etherip.MinFrameLen)); err != nil {
		t.Errorf("etherip.Marshal(min frame) err = %v", err)
	}
}

func TestUnmarshalValidation(t *testing.T) {
	frame := testFrame(t)
	valid, err := etherip.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		want   error
		mutate func([]byte) []byte
		name   string
	}{
		{name: "empty", mutate: func([]byte) []byte { return nil }, want: etherip.ErrTooShort},
		{name: "header only", mutate: func(b []byte) []byte { return b[:etherip.HeaderLen] }, want: etherip.ErrTooShort},
		{name: "short frame", mutate: func(b []byte) []byte { return b[:etherip.HeaderLen+13] }, want: etherip.ErrTooShort},
		{name: "version 0", mutate: func(b []byte) []byte { b[0] = 0x00; return b }, want: etherip.ErrInvalidVersion},
		{name: "version 2", mutate: func(b []byte) []byte { b[0] = 0x20; return b }, want: etherip.ErrInvalidVersion},
		{name: "version 15", mutate: func(b []byte) []byte { b[0] = 0xf0; return b }, want: etherip.ErrInvalidVersion},
		{name: "reserved low nibble", mutate: func(b []byte) []byte { b[0] = 0x31; return b }, want: etherip.ErrReservedBits},
		{name: "reserved second byte", mutate: func(b []byte) []byte { b[1] = 0x01; return b }, want: etherip.ErrReservedBits},
		{name: "reserved all", mutate: func(b []byte) []byte { b[0], b[1] = 0x3f, 0xff; return b }, want: etherip.ErrReservedBits},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := tc.mutate(bytes.Clone(valid))
			if _, err := etherip.Unmarshal(data); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestParseFrame(t *testing.T) {
	frame := testFrame(t)
	f, err := etherip.ParseFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.Dst, dstMAC) || !bytes.Equal(f.Src, srcMAC) {
		t.Fatalf("MACs = %s -> %s", f.Src, f.Dst)
	}
	if f.EtherType != etherip.EtherTypeIPv4 || f.VLAN != nil {
		t.Fatalf("EtherType/VLAN = 0x%04x/%v", f.EtherType, f.VLAN)
	}
	if string(f.Payload) != "hello etherip" {
		t.Fatalf("Payload = %q", f.Payload)
	}
	if f.IsBroadcast() || f.IsMulticast() {
		t.Fatal("unicast frame classified as broadcast/multicast")
	}
	if _, err := etherip.ParseFrame(frame[:13]); !errors.Is(err, etherip.ErrFrameTooShort) {
		t.Fatalf("short frame err = %v", err)
	}
}

func TestParseFrameBroadcastMulticast(t *testing.T) {
	for _, tc := range []struct {
		dst       net.HardwareAddr
		broadcast bool
		multicast bool
	}{
		{net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, true, false},
		{net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x01}, false, true}, // IPv4 multicast
		{net.HardwareAddr{0x33, 0x33, 0x00, 0x00, 0x00, 0x01}, false, true}, // IPv6 multicast
		{dstMAC, false, false},
	} {
		frame, err := etherip.BuildFrame(tc.dst, srcMAC, etherip.EtherTypeIPv6, nil)
		if err != nil {
			t.Fatal(err)
		}
		f, err := etherip.ParseFrame(frame)
		if err != nil {
			t.Fatal(err)
		}
		if f.IsBroadcast() != tc.broadcast || f.IsMulticast() != tc.multicast {
			t.Errorf("%s: broadcast=%v multicast=%v, want %v/%v",
				tc.dst, f.IsBroadcast(), f.IsMulticast(), tc.broadcast, tc.multicast)
		}
	}
}

func TestVLANRoundTrip(t *testing.T) {
	want := etherip.VLAN{PCP: 5, DEI: true, VID: 100, EtherType: etherip.EtherTypeIPv6}
	frame, err := etherip.BuildVLANFrame(dstMAC, srcMAC, want, []byte("tagged"))
	if err != nil {
		t.Fatal(err)
	}
	// TPID 0x8100, TCI = PCP<<13 | DEI<<12 | VID.
	if frame[12] != 0x81 || frame[13] != 0x00 {
		t.Fatalf("TPID = %02x%02x", frame[12], frame[13])
	}
	tci := uint16(frame[14])<<8 | uint16(frame[15])
	if tci != 5<<13|1<<12|100 {
		t.Fatalf("TCI = 0x%04x", tci)
	}
	// Through EtherIP and back.
	pkt, err := etherip.Encapsulate(frame)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := etherip.Decapsulate(pkt)
	if err != nil {
		t.Fatal(err)
	}
	f, err := etherip.ParseFrame(dec)
	if err != nil {
		t.Fatal(err)
	}
	if f.VLAN == nil || *f.VLAN != want {
		t.Fatalf("VLAN = %+v, want %+v", f.VLAN, want)
	}
	if f.EtherType != etherip.EtherTypeIPv6 || string(f.Payload) != "tagged" {
		t.Fatalf("inner type/payload = 0x%04x/%q", f.EtherType, f.Payload)
	}
}

func TestVLANEdgeValues(t *testing.T) {
	for _, vlan := range []etherip.VLAN{
		{PCP: 0, VID: 0, EtherType: etherip.EtherTypeIPv4},
		{PCP: 7, DEI: true, VID: 4095, EtherType: etherip.EtherTypeARP},
	} {
		frame, err := etherip.BuildVLANFrame(dstMAC, srcMAC, vlan, nil)
		if err != nil {
			t.Fatal(err)
		}
		f, err := etherip.ParseFrame(frame)
		if err != nil {
			t.Fatal(err)
		}
		if f.VLAN == nil || *f.VLAN != vlan {
			t.Fatalf("VLAN = %+v, want %+v", f.VLAN, vlan)
		}
	}
	for _, vlan := range []etherip.VLAN{{PCP: 8}, {VID: 4096}} {
		if _, err := etherip.BuildVLANFrame(dstMAC, srcMAC, vlan, nil); !errors.Is(err, etherip.ErrInvalidVLAN) {
			t.Errorf("etherip.BuildVLANFrame(%+v) err = %v", vlan, err)
		}
	}
}

func TestTruncatedVLAN(t *testing.T) {
	frame, err := etherip.BuildVLANFrame(dstMAC, srcMAC, etherip.VLAN{VID: 1, EtherType: etherip.EtherTypeIPv4}, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{14, 15, 16, 17} {
		if _, err := etherip.ParseFrame(frame[:n]); !errors.Is(err, etherip.ErrTruncatedVLAN) {
			t.Errorf("etherip.ParseFrame(%d bytes) err = %v, want etherip.ErrTruncatedVLAN", n, err)
		}
	}
}

func TestBuildFrameInvalidMAC(t *testing.T) {
	short := net.HardwareAddr{0x00, 0x11}
	if _, err := etherip.BuildFrame(short, srcMAC, etherip.EtherTypeIPv4, nil); !errors.Is(err, etherip.ErrInvalidMAC) {
		t.Errorf("dst err = %v", err)
	}
	if _, err := etherip.BuildFrame(dstMAC, nil, etherip.EtherTypeIPv4, nil); !errors.Is(err, etherip.ErrInvalidMAC) {
		t.Errorf("src err = %v", err)
	}
	if _, err := etherip.BuildVLANFrame(short, srcMAC, etherip.VLAN{}, nil); !errors.Is(err, etherip.ErrInvalidMAC) {
		t.Errorf("vlan dst err = %v", err)
	}
}

func TestFrameString(t *testing.T) {
	f, err := etherip.ParseFrame(testFrame(t))
	if err != nil {
		t.Fatal(err)
	}
	if s := f.String(); s == "" {
		t.Fatal("empty String()")
	}
}

func FuzzUnmarshal(f *testing.F) {
	frame, _ := etherip.BuildFrame(dstMAC, srcMAC, etherip.EtherTypeIPv4, []byte("seed"))
	pkt, _ := etherip.Marshal(frame)
	f.Add(pkt)
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := etherip.Unmarshal(data)
		if err != nil {
			return
		}
		// Anything that decodes must re-encode identically and parse
		// as a frame header (VLAN truncation aside).
		wire, err := p.MarshalBinary()
		if err != nil {
			t.Fatalf("re-marshal: %v", err)
		}
		if !bytes.Equal(wire, data) {
			t.Fatalf("re-encode mismatch: %x vs %x", wire, data)
		}
		if _, err := etherip.ParseFrame(p.Frame); err != nil && !errors.Is(err, etherip.ErrTruncatedVLAN) {
			t.Fatalf("etherip.ParseFrame: %v", err)
		}
	})
}
