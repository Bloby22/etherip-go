package etherip

import "sync/atomic"

// Stats counts encapsulated and decapsulated packets.
type Stats struct {
	Encapsulated atomic.Uint64
	Decapsulated atomic.Uint64
	Errors       atomic.Uint64
}

// EncapsulateCounted encapsulates a frame and records the outcome.
func (s *Stats) EncapsulateCounted(frame []byte) ([]byte, error) {
	out, err := Encapsulate(frame)
	if err != nil {
		s.Errors.Add(1)
		return nil, err
	}
	s.Encapsulated.Add(1)
	return out, nil
}

// DecapsulateCounted decapsulates a packet and records the outcome.
func (s *Stats) DecapsulateCounted(packet []byte) ([]byte, error) {
	frame, err := Decapsulate(packet)
	if err != nil {
		s.Errors.Add(1)
		return nil, err
	}
	s.Decapsulated.Add(1)
	return frame, nil
}
