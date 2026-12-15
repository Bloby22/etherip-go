# etherip

A small, dependency-free Go package for **EtherIP** ([RFC 3378](https://www.rfc-editor.org/rfc/rfc3378)):
tunneling Ethernet frames inside IP datagrams.

EtherIP packets are carried as the payload of an IP datagram with IP
protocol number **97**. Each packet is a 16-bit header followed by a
complete Ethernet frame without its frame check sequence (FCS):

```
 0                   1
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version|       Reserved        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|        Ethernet frame ...     |
```

- **Version** (4 bits) must be `3`.
- **Reserved** (12 bits) must be zero.
- The **Ethernet frame** starts with the destination MAC address. The FCS
  is not carried.

This package handles the EtherIP header and Ethernet frame parsing. It
does not open sockets: sending and receiving raw IP protocol 97 datagrams
(or handing packets to a TUN/TAP device) is up to the caller, which keeps
the package usable in tests, packet processors, and tunnel endpoints
alike.

## Install

```sh
go get github.com/Bloby22/etherip
```

## Usage

Encapsulate an Ethernet frame for transmission:

```go
package main

import (
	"fmt"
	"net"

	"github.com/Bloby22/etherip"
)

func main() {
	dst, _ := net.ParseMAC("00:11:22:33:44:55")
	src, _ := net.ParseMAC("66:77:88:99:aa:bb")

	frame, err := etherip.BuildFrame(dst, src, etherip.EtherTypeIPv4, payload)
	if err != nil {
		panic(err)
	}
	packet, err := etherip.Encapsulate(frame)
	if err != nil {
		panic(err)
	}
	// Send packet as the payload of an IP datagram with
	// protocol number etherip.Protocol (97).
	fmt.Printf("% x\n", packet)
}
```

Decapsulate a received packet and inspect the frame, including 802.1Q
VLAN tags:

```go
frame, err := etherip.Decapsulate(packet)
if err != nil {
	// ErrInvalidVersion, ErrReservedBits, ErrTooShort, ...
}
eth, err := etherip.ParseFrame(frame)
if err != nil {
	// ErrFrameTooShort, ErrTruncatedVLAN
}
fmt.Println(eth.Src, "->", eth.Dst, "ethertype", eth.EtherType)
if eth.VLAN != nil {
	fmt.Println("VLAN", eth.VLAN.VID, "priority", eth.VLAN.PCP)
}
```

Tagged frames can be built with `BuildVLANFrame`. `Packet` also
implements `encoding.BinaryMarshaler` / `BinaryUnmarshaler`.

## API

| Function | Purpose |
| --- | --- |
| `Marshal(frame)` / `Encapsulate(frame)` | Wrap an Ethernet frame (no FCS) in an EtherIP header |
| `Unmarshal(data)` / `Decapsulate(data)` | Validate and unwrap an EtherIP packet |
| `ParseFrame(frame)` | Parse MACs, EtherType, and optional 802.1Q tag |
| `BuildFrame(dst, src, etherType, payload)` | Build an untagged Ethernet frame |
| `BuildVLANFrame(dst, src, vlan, payload)` | Build an 802.1Q-tagged frame |
| `Protocol`, `Version`, `HeaderLen`, `MinFrameLen` | RFC 3378 constants (97, 3, 2, 14) |

Validation is strict: wrong version, non-zero reserved bits, and frames
shorter than 14 bytes are rejected with sentinel errors
(`ErrInvalidVersion`, `ErrReservedBits`, `ErrTooShort`,
`ErrFrameTooShort`, `ErrTruncatedVLAN`) that work with `errors.Is`.

## License

MIT
