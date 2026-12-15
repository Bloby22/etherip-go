package etherip

import (
	"bytes"
	"errors"
	"net"
	"testing"
)

var (
	dstMAC = net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	srcMAC = net.HardwareAddr{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb}
)

func testFrame(t *testing.T) []byte {
	t.Helper()
	frame, err := BuildFrame(dstMAC, srcMAC, EtherTypeIPv4, []byte("hello etherip"))
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

func TestConstants(t *testing.T) {
	if Protocol != 97 {
		t.Errorf("Protocol = %d, want 97", Protocol)
	}
	if Version != 3 || HeaderLen != 2 || MinFrameLen != 14 {
		t.Errorf("Version/HeaderLen/MinFrameLen = %d/%d/%d", Version, HeaderLen, MinFrameLen)
	}
}

func TestMarshalWireFormat(t *testing.T) {
	frame := testFrame(t)
	pkt, err := Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	// RFC 3378: version 3 in the top nibble, 12 reserved bits zero.
	if pkt[0] != 0x30 || pkt[1] != 0x00 {
		t.Fatalf("header = %02x %02x, want 30 00", pkt[0], pkt[1])
	}
	if !bytes.Equal(pkt[HeaderLen:], frame) {
		t.Fatal("frame not carried verbatim")
	}
	// Mutating the input must not affect the packet.
	frame[0] ^= 0xff
	if pkt[HeaderLen] == frame[0] {
		t.Fatal("Marshal did not copy the frame")
	}
}

func TestRoundTrip(t *testing.T) {
	frame := testFrame(t)
	pkt, err := Encapsulate(frame)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decapsulate(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, frame) {
		t.Fatalf("round trip mismatch:\n got %x\nwant %x", got, frame)
	}
	// Decapsulate returns a copy.
	pkt[HeaderLen] ^= 0xff
	if got[0] == pkt[HeaderLen] {
		t.Fatal("Decapsulate did not copy the frame")
	}
}

func TestPacketBinary(t *testing.T) {
	frame := testFrame(t)
	wire, err := Packet{Frame: frame}.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var p Packet
	if err := p.UnmarshalBinary(wire); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p.Frame, frame) {
		t.Fatal("binary round trip mismatch")
	}
	eth, err := p.Ethernet()
	if err != nil {
		t.Fatal(err)
	}
	if eth.EtherType != EtherTypeIPv4 || string(eth.Payload) != "hello etherip" {
		t.Fatalf("Ethernet() = %+v", eth)
	}
}

func TestMarshalTooShort(t *testing.T) {
	for _, n := range []int{0, 1, 13} {
		if _, err := Marshal(make([]byte, n)); !errors.Is(err, ErrFrameTooShort) {
			t.Errorf("Marshal(%d bytes) err = %v, want ErrFrameTooShort", n, err)
		}
	}
	if _, err := Marshal(make([]byte, MinFrameLen)); err != nil {
		t.Errorf("Marshal(min frame) err = %v", err)
	}
}

func TestUnmarshalValidation(t *testing.T) {
	frame := testFrame(t)
	valid, err := Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func([]byte) []byte
		want   error
	}{
		{"empty", func([]byte) []byte { return nil }, ErrTooShort},
		{"header only", func(b []byte) []byte { return b[:HeaderLen] }, ErrTooShort},
		{"short frame", func(b []byte) []byte { return b[:HeaderLen+13] }, ErrTooShort},
		{"version 0", func(b []byte) []byte { b[0] = 0x00; return b }, ErrInvalidVersion},
		{"version 2", func(b []byte) []byte { b[0] = 0x20; return b }, ErrInvalidVersion},
		{"version 15", func(b []byte) []byte { b[0] = 0xf0; return b }, ErrInvalidVersion},
		{"reserved low nibble", func(b []byte) []byte { b[0] = 0x31; return b }, ErrReservedBits},
		{"reserved second byte", func(b []byte) []byte { b[1] = 0x01; return b }, ErrReservedBits},
		{"reserved all", func(b []byte) []byte { b[0], b[1] = 0x3f, 0xff; return b }, ErrReservedBits},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := tc.mutate(bytes.Clone(valid))
			if _, err := Unmarshal(data); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestParseFrame(t *testing.T) {
	frame := testFrame(t)
	f, err := ParseFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.Dst, dstMAC) || !bytes.Equal(f.Src, srcMAC) {
		t.Fatalf("MACs = %s -> %s", f.Src, f.Dst)
	}
	if f.EtherType != EtherTypeIPv4 || f.VLAN != nil {
		t.Fatalf("EtherType/VLAN = 0x%04x/%v", f.EtherType, f.VLAN)
	}
	if string(f.Payload) != "hello etherip" {
		t.Fatalf("Payload = %q", f.Payload)
	}
	if f.IsBroadcast() || f.IsMulticast() {
		t.Fatal("unicast frame classified as broadcast/multicast")
	}
	if _, err := ParseFrame(frame[:13]); !errors.Is(err, ErrFrameTooShort) {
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
		frame, err := BuildFrame(tc.dst, srcMAC, EtherTypeIPv6, nil)
		if err != nil {
			t.Fatal(err)
		}
		f, err := ParseFrame(frame)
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
	want := VLAN{PCP: 5, DEI: true, VID: 100, EtherType: EtherTypeIPv6}
	frame, err := BuildVLANFrame(dstMAC, srcMAC, want, []byte("tagged"))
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
	pkt, err := Encapsulate(frame)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := Decapsulate(pkt)
	if err != nil {
		t.Fatal(err)
	}
	f, err := ParseFrame(dec)
	if err != nil {
		t.Fatal(err)
	}
	if f.VLAN == nil || *f.VLAN != want {
		t.Fatalf("VLAN = %+v, want %+v", f.VLAN, want)
	}
	if f.EtherType != EtherTypeIPv6 || string(f.Payload) != "tagged" {
		t.Fatalf("inner type/payload = 0x%04x/%q", f.EtherType, f.Payload)
	}
}

func TestVLANEdgeValues(t *testing.T) {
	for _, vlan := range []VLAN{
		{PCP: 0, VID: 0, EtherType: EtherTypeIPv4},
		{PCP: 7, DEI: true, VID: 4095, EtherType: EtherTypeARP},
	} {
		frame, err := BuildVLANFrame(dstMAC, srcMAC, vlan, nil)
		if err != nil {
			t.Fatal(err)
		}
		f, err := ParseFrame(frame)
		if err != nil {
			t.Fatal(err)
		}
		if f.VLAN == nil || *f.VLAN != vlan {
			t.Fatalf("VLAN = %+v, want %+v", f.VLAN, vlan)
		}
	}
	for _, vlan := range []VLAN{{PCP: 8}, {VID: 4096}} {
		if _, err := BuildVLANFrame(dstMAC, srcMAC, vlan, nil); !errors.Is(err, ErrInvalidVLAN) {
			t.Errorf("BuildVLANFrame(%+v) err = %v", vlan, err)
		}
	}
}

func TestTruncatedVLAN(t *testing.T) {
	frame, err := BuildVLANFrame(dstMAC, srcMAC, VLAN{VID: 1, EtherType: EtherTypeIPv4}, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{14, 15, 16, 17} {
		if _, err := ParseFrame(frame[:n]); !errors.Is(err, ErrTruncatedVLAN) {
			t.Errorf("ParseFrame(%d bytes) err = %v, want ErrTruncatedVLAN", n, err)
		}
	}
}

func TestBuildFrameInvalidMAC(t *testing.T) {
	short := net.HardwareAddr{0x00, 0x11}
	if _, err := BuildFrame(short, srcMAC, EtherTypeIPv4, nil); !errors.Is(err, ErrInvalidMAC) {
		t.Errorf("dst err = %v", err)
	}
	if _, err := BuildFrame(dstMAC, nil, EtherTypeIPv4, nil); !errors.Is(err, ErrInvalidMAC) {
		t.Errorf("src err = %v", err)
	}
	if _, err := BuildVLANFrame(short, srcMAC, VLAN{}, nil); !errors.Is(err, ErrInvalidMAC) {
		t.Errorf("vlan dst err = %v", err)
	}
}

func TestFrameString(t *testing.T) {
	f, err := ParseFrame(testFrame(t))
	if err != nil {
		t.Fatal(err)
	}
	if s := f.String(); s == "" {
		t.Fatal("empty String()")
	}
}

func FuzzUnmarshal(f *testing.F) {
	frame, _ := BuildFrame(dstMAC, srcMAC, EtherTypeIPv4, []byte("seed"))
	pkt, _ := Marshal(frame)
	f.Add(pkt)
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Unmarshal(data)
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
		if _, err := ParseFrame(p.Frame); err != nil && !errors.Is(err, ErrTruncatedVLAN) {
			t.Fatalf("ParseFrame: %v", err)
		}
	})
}
