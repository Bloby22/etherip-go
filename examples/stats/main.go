// Command example shows EtherIP encapsulation with statistics.
package main

import (
	"fmt"
	"net"

	"github.com/Bloby22/etherip/pkg/etherip"
)

func main() {
	frame, err := etherip.BuildFrame(
		net.HardwareAddr{0xaa, 0, 0, 0, 0, 1},
		net.HardwareAddr{0xbb, 0, 0, 0, 0, 2},
		etherip.EtherTypeIPv4, []byte("hello"))
	if err != nil {
		panic(err)
	}
	var stats etherip.Stats
	packet, err := stats.EncapsulateCounted(frame)
	if err != nil {
		panic(err)
	}
	fmt.Printf("packet: %x\nencapsulated: %d\n", packet, stats.Encapsulated.Load())
}
