# Architecture

- `pkg/etherip` - public API: encapsulation, frames, statistics
- `internal/wire` - EtherIP header codec (RFC 3378)
- `internal/ethernet` - MAC and frame primitives
- `internal/validate` - input validation
- `internal/ethertype` - EtherType names and length/type classification
- `internal/mac` - MAC address classification (unicast, locally administered, OUI)
- `tests` - black-box tests and fuzzing
- `.github/workflows` - CI
