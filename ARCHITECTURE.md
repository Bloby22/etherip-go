# Architecture

- `pkg/etherip` - public API: encapsulation, frames, statistics
- `internal/wire` - EtherIP header codec (RFC 3378)
- `internal/ethernet` - MAC and frame primitives
- `internal/validate` - input validation
- `tests` - black-box tests and fuzzing
