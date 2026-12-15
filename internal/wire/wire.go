// Package wire encodes and decodes the 16-bit EtherIP header defined
// by RFC 3378. It is internal: callers use pkg/etherip, which maps
// these errors onto its exported sentinel errors.
package wire

import "errors"

// HeaderLen is the length of the EtherIP header in bytes.
const HeaderLen = 2

// Version is the EtherIP version defined by RFC 3378.
const Version = 3

var (
	// ErrTooShort is returned when data is shorter than the header.
	ErrTooShort = errors.New("wire: header too short")
	// ErrInvalidVersion is returned when the version nibble is not 3.
	ErrInvalidVersion = errors.New("wire: invalid version")
	// ErrReservedBits is returned when reserved bits are non-zero.
	ErrReservedBits = errors.New("wire: reserved bits must be zero")
)

// Encode writes the EtherIP header (version 3, reserved bits zero)
// into dst, which must be at least HeaderLen bytes.
func Encode(dst []byte) {
	dst[0] = Version << 4
	dst[1] = 0
}

// Decode validates the EtherIP header at the start of data.
func Decode(data []byte) error {
	if len(data) < HeaderLen {
		return ErrTooShort
	}
	if v := data[0] >> 4; v != Version {
		return ErrInvalidVersion
	}
	if data[0]&0x0f != 0 || data[1] != 0 {
		return ErrReservedBits
	}
	return nil
}
