# galben-p2p-compact

Implements compact block exchange for the Galben P2P network.

This repository is an internal Go module of the Galben node (`galben.org/node/internal/p2p/compact`).

## Features

- Compact block encoding and decoding
- Requests and responses for missing transaction data
- Full block reconstruction

## Requirements

- Go 1.27.4 or later, as specified in `go.mod`.
- The related Galben modules in sibling directories, using the shared Go workspace.

## Testing

Run from this repository directory:

```sh
go test ./...
```

## License

Released into the public domain under the Unlicense. See [LICENSE](LICENSE) for details.
