// Command etherip is a small demo CLI for the etherip package:
// it encapsulates an Ethernet frame (hex) into an EtherIP packet and
// decapsulates an EtherIP packet (hex) back into a frame.
package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/Bloby22/etherip/pkg/etherip"
)

func usage() {
	fmt.Fprintf(os.Stderr, `usage: etherip <command> <hex>

commands:
  encapsulate <hex-frame>    wrap an Ethernet frame (no FCS) in an EtherIP header
  decapsulate <hex-packet>   unwrap an EtherIP packet and describe the frame

example:
  etherip encapsulate 00112233445566778899aabb0800deadbeef
`)
}

func run(args []string) error {
	if len(args) != 2 {
		usage()
		os.Exit(2)
	}
	data, err := hex.DecodeString(strings.TrimPrefix(args[1], "0x"))
	if err != nil {
		return fmt.Errorf("invalid hex: %w", err)
	}
	switch args[0] {
	case "encapsulate", "encap":
		packet, err := etherip.Encapsulate(data)
		if err != nil {
			return err
		}
		fmt.Println(hex.EncodeToString(packet))
	case "decapsulate", "decap":
		frame, err := etherip.Decapsulate(data)
		if err != nil {
			return err
		}
		fmt.Println(hex.EncodeToString(frame))
		eth, err := etherip.ParseFrame(frame)
		if err != nil {
			return err
		}
		fmt.Printf("%s -> %s ethertype 0x%04x", eth.Src, eth.Dst, eth.EtherType)
		if name := eth.EtherTypeName(); name != "" {
			fmt.Printf(" (%s)", name)
		}
		if eth.VLAN != nil {
			fmt.Printf(" vlan %d priority %d", eth.VLAN.VID, eth.VLAN.PCP)
		}
		fmt.Println()
	default:
		usage()
		os.Exit(2)
	}
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "etherip:", err)
		os.Exit(1)
	}
}
