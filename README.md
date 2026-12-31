# galben-p2p-compact

Implements compact block exchange for the Galben P2P network.

This repository is an internal Go module of the Galben node (`galben.org/node/internal/p2p/compact`).

## Features

- Compact block encoding and decoding
- Requests and responses for missing transaction data
- Full block reconstruction

## Encoding modes

| Mode | Content |
| --- | --- |
| Mixed (`0x01`) | Both reward payments and every stake deposit in full, plus an 8-byte short ID for each remaining transaction |
| Short (`0x02`) | Only short IDs, one per transaction |

`Encode` uses the mixed mode unless its size exceeds 524,288 bytes (512 KiB). A receiver rejects a block that uses the wrong mode for its size. Genesis has no compact form.

## Trust

The producer signature covers the block hash. It does not cover the mode, the short IDs or the embedded transactions, and any relay can alter them. Treat a `Candidate` as untrusted until `AssembleWithRules` succeeds.

| Function | Input |
| --- | --- |
| `Split`, `Encode` | Blocks that are already validated. They only check the framing. |
| `DecodeWithRules`, `Respond`, `ParseResponse` | Untrusted messages |

`Respond` returns `ErrMismatch` when the request is well formed but a short ID does not match the block. The requester may have received an altered announcement, so do not penalize it.

## Reconstruction

1. `DecodeWithRules` checks the announcement and returns a `Candidate`. Its `Missing` list contains the index and short ID of every abbreviated transaction.
2. Fill `Candidate.Parts` with local transactions. For the rest, send up to 256 entries per page with `Request`. The remote peer answers with `Respond`.
3. `ParseResponse` checks each returned index and short ID. A response can be partial, with a maximum of 4 MiB, so request the remaining entries again.
4. `Candidate.AssembleWithRules` rebuilds the original bytes and checks the hash, producer signature and Merkle root.

Short IDs can collide. If assembly fails, request the affected transactions or the complete block. A failure does not prove that the original block is invalid. After assembly, validate the block with `galben-validation`.

`Split` divides a serialized block into its transactions without copying them. The returned slices refer to the input. Functions ending in `WithRules` receive the rules of the network, which can be the experimental ones of a testnet.

## Flow

```text
relay:     block -> Encode -> gossip or GetCompactBlock response
receiver:  DecodeWithRules -> Candidate -> parts from the mempool
             -> Request -> peer: Split and Respond -> ParseResponse -> remaining parts
             -> AssembleWithRules -> original block bytes
```

## Ports and adapters

The module has no interfaces. `Candidate.Parts` is where the caller supplies the transactions, whatever their origin.

| Source of the parts | Supplied by |
| --- | --- |
| Local mempool | `galben-ledger`, with `MatchBatch` |
| Other peers | `galben-p2p-service`, with `GetBlockTxs` requests over `galben-p2p-transport` |

`galben-p2p-service` is the only consumer. It limits the memory and the number of simultaneous reconstructions, and downloads the complete block when the reconstruction fails.

## Example

```go
package compact_test

import (
	"galben.org/node/internal/block"
	"galben.org/node/internal/p2p/compact"
)

// rebuild completes an announcement with transactions known by short ID.
func rebuild(announcement []byte, chain [32]byte, rules block.Rules, known map[[8]byte][]byte) ([]byte, error) {
	c, err := compact.DecodeWithRules(announcement, rules)
	if err != nil {
		return nil, err
	}
	for _, entry := range c.Missing {
		c.Parts[entry.Index] = known[entry.ID]
	}
	// Assembly fails if any part is still missing or does not match.
	return c.AssembleWithRules(chain, rules)
}
```

## Requirements

- Go 1.27.4 or later, as specified in `go.mod`.
- The Galben module versions pinned in `go.mod`, from the module cache or a configured proxy. To work on several modules together, add their sibling checkouts to a local Go workspace.

## Build

This is a library, so `go build` only checks that it compiles. Build it once for each profile:

```sh
go build ./...
go build -tags=testnet ./...
```

## Testing

Run both build profiles from this repository directory:

```sh
go test ./...
go test -tags=testnet ./...
```

Add `-short` to skip the test with 20,000 transactions.

To fuzz the message parsers, limit minimization. Otherwise Go spends most of the time reducing large inputs:

```sh
go test -run '^$' -fuzz FuzzCompact -fuzztime 5m -fuzzminimizetime 20x .
```

## License

Released into the public domain under the Unlicense. See [LICENSE](LICENSE) for details.
