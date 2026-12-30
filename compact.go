// Package compact preserves the original transaction bytes, including signatures.
package compact

import (
	"errors"

	"galben.org/node/internal/block"
	"galben.org/node/internal/identity"
	"galben.org/node/internal/p2p"
	"galben.org/node/internal/transaction"
)

// Entry identifies a transaction that is missing from a compact block.
type Entry struct {
	Index uint32
	ID    p2p.Short
}

// Candidate is a block under reconstruction. Parts has one position for each
// transaction, and those listed in Missing are still nil.
type Candidate struct {
	Block   block.Block
	Short   bool
	Parts   [][]byte
	Missing []Entry
}

// Short names for the helpers of the protocol module.
var be = p2p.BE
var invalid = p2p.ErrInvalid

// ErrMismatch reports a well-formed request whose short ID differs from the
// block entry at that index. The requester may have received altered short IDs.
var ErrMismatch = errors.New("short transaction ID mismatch")

// Split references a locally validated frame without copying its body. It only
// checks the framing. Never use it to validate transactions from a peer.
func Split(raw []byte) ([][]byte, error) {
	if len(raw) < block.FixedSize || len(raw) > block.MaxBlockSize {
		return nil, invalid
	}
	// Offset 64 skips the block hash.
	var h block.Header
	if h.UnmarshalBinary(raw[64:64+block.HeaderSize]) != nil || h.Height == 0 || h.TransactionCount < 2 || h.TransactionCount > block.MaxTransactionsPerBlock {
		return nil, invalid
	}
	parts := make([][]byte, h.TransactionCount)
	b := raw[64+block.HeaderSize : len(raw)-identity.SignatureSize]
	for i := range parts {
		n, e := transaction.PrefixLen(b)
		if e != nil {
			return nil, e
		}
		parts[i] = b[:n:n]
		b = b[n:]
	}
	if len(b) != 0 {
		return nil, invalid
	}
	return parts, nil
}

// mixedSize returns the size of the mixed encoding and the number of complete
// transactions in it.
func mixedSize(parts [][]byte) (size, count int) {
	size = p2p.CompactBlockPrefixSize + 4
	for _, b := range parts {
		if len(b) > 1 && !p2p.Individual(b[1]) {
			size += 4 + len(b)
			count++
		} else {
			size += 8
		}
	}
	return
}

// Encode builds the compact form of a validated block.
func Encode(raw []byte) ([]byte, error) {
	parts, e := Split(raw)
	if e != nil {
		return nil, e
	}
	size, n := mixedSize(parts)
	mode := byte(p2p.CompactModeMixed)
	// The mixed form does not fit in a gossip message, so send only short
	// IDs.
	if size > p2p.MaxGossipPayloadSize {
		mode = p2p.CompactModeShort
		size = p2p.CompactBlockPrefixSize + 8*len(parts)
	}
	out := make([]byte, 1, size)
	out[0] = mode
	// Hash, header and signature are the same in both modes.
	out = append(out, raw[:64+block.HeaderSize]...)
	out = append(out, raw[len(raw)-identity.SignatureSize:]...)
	if mode == p2p.CompactModeMixed {
		out = be.AppendUint32(out, uint32(n))
		for i, b := range parts {
			if !p2p.Individual(b[1]) {
				out = append(be.AppendUint32(out, uint32(i)), b...)
			}
		}
	}
	for _, b := range parts {
		if mode == p2p.CompactModeShort || p2p.Individual(b[1]) {
			id := p2p.ShortID(b)
			out = append(out, id[:]...)
		}
	}
	return out, nil
}

// Decode decodes an announcement with the compiled rules.
func Decode(b []byte) (*Candidate, error) {
	return DecodeWithRules(b, block.DefaultRules())
}

// DecodeWithRules checks the structure of an untrusted announcement.
func DecodeWithRules(b []byte, rules block.Rules) (*Candidate, error) {
	if len(b) < p2p.CompactBlockPrefixSize || len(b) > p2p.MaxGossipPayloadSize {
		return nil, invalid
	}
	c := &Candidate{Short: b[0] == p2p.CompactModeShort}
	if !c.Short && b[0] != p2p.CompactModeMixed {
		return nil, invalid
	}
	copy(c.Block.Hash[:], b[1:65])
	h := &c.Block.Header
	// The declared hash must match the header before anything else is read.
	if h.UnmarshalBinary(b[65:65+block.HeaderSize]) != nil || h.Height == 0 || !h.ValidCount(rules) || c.Block.CheckHash() != nil {
		return nil, invalid
	}
	copy(c.Block.Signature[:], b[65+block.HeaderSize:p2p.CompactBlockPrefixSize])
	b = b[p2p.CompactBlockPrefixSize:]
	c.Parts = make([][]byte, h.TransactionCount)
	if !c.Short {
		if len(b) < 4 {
			return nil, invalid
		}
		// The embedded transactions must include both rewards and, when it is
		// mandatory, at least one deposit.
		n := be.Uint32(b)
		b = b[4:]
		if n < 2 || n > h.TransactionCount || h.Height >= rules.StakeActivationHeight && n < 3 {
			return nil, invalid
		}
		var prev uint32
		for i := range n {
			if len(b) < 4 {
				return nil, invalid
			}
			j := be.Uint32(b)
			b = b[4:]
			if j >= h.TransactionCount || i > 0 && j <= prev || i < 2 && j != i {
				return nil, invalid
			}
			tx, k, e := transaction.DecodePrefix(b)
			if e != nil {
				return nil, e
			}
			t := tx.TypeCode()
			if i == 0 && t != transaction.TypeBlockSubsidy || i == 1 && t != transaction.TypeFeePayment || i >= 2 && t != transaction.TypeStakeDeposit {
				return nil, invalid
			}
			c.Parts[j] = b[:k:k]
			prev = j
			b = b[k:]
		}
	}
	// Each empty position takes the next short ID.
	for i, p := range c.Parts {
		if p == nil {
			if len(b) < 8 {
				return nil, invalid
			}
			c.Missing = append(c.Missing, Entry{uint32(i), p2p.Short(b[:8])})
			b = b[8:]
		}
	}
	if len(b) != 0 {
		return nil, invalid
	}
	return c, nil
}

// Assemble rebuilds the block with the compiled rules.
func (c *Candidate) Assemble(chain [32]byte) ([]byte, error) {
	return c.AssembleWithRules(chain, block.DefaultRules())
}

// AssembleWithRules joins the parts and verifies the complete block. All
// parts must be present.
func (c *Candidate) AssembleWithRules(chain [32]byte, rules block.Rules) ([]byte, error) {
	size := block.FixedSize
	for _, p := range c.Parts {
		if len(p) < 2 || len(p) > rules.MaxBlockSize-size {
			return nil, invalid
		}
		size += len(p)
	}
	// Each block has a single valid mode, which depends on its size.
	mixed, _ := mixedSize(c.Parts)
	if c.Short != (mixed > p2p.MaxGossipPayloadSize) {
		return nil, invalid
	}
	// A transaction found locally must match its short ID.
	for _, e := range c.Missing {
		p := c.Parts[e.Index]
		if !c.Short && !p2p.Individual(p[1]) || p2p.ShortID(p) != e.ID {
			return nil, invalid
		}
	}
	raw := make([]byte, 0, size)
	raw = append(raw, c.Block.Hash[:]...)
	h, err := c.Block.Header.MarshalBinary()
	if err != nil {
		return nil, err
	}
	raw = append(raw, h...)
	for _, p := range c.Parts {
		raw = append(raw, p...)
	}
	raw = append(raw, c.Block.Signature[:]...)
	// Decode the result again to check the signature and the Merkle root.
	var b block.Block
	if err := b.UnmarshalWithRules(raw, rules); err != nil {
		return nil, err
	}
	if err := b.VerifyWithRules(chain, rules); err != nil {
		return nil, err
	}
	return raw, nil
}

// Request encodes a request for missing transactions.
func Request(hash p2p.Hash, list []Entry) []byte {
	b := be.AppendUint32(hash[:], uint32(len(list)))
	for _, e := range list {
		b = append(be.AppendUint32(b, e.Index), e.ID[:]...)
	}
	return b
}

// Respond builds the answer to a request. The parts come from Split. Entries
// that do not fit in the message are left out.
func Respond(b []byte, parts [][]byte) ([]byte, error) {
	if len(b) < 68 {
		return nil, invalid
	}
	n := be.Uint32(b[64:])
	if n > p2p.MaxRequestedTransactions {
		return nil, p2p.ErrLimit
	}
	if n == 0 || int(n) > len(parts) || len(b) != 68+12*int(n) {
		return nil, invalid
	}
	out := append([]byte(nil), b[:68]...)
	b = b[68:]
	var prev, count uint32
	for i := range n {
		j := be.Uint32(b)
		if int64(j) >= int64(len(parts)) || i > 0 && j <= prev {
			return nil, invalid
		}
		if p2p.ShortID(parts[j]) != p2p.Short(b[4:12]) {
			return nil, ErrMismatch
		}
		// Skip a transaction that does not fit. The peer will request it
		// again.
		if len(out)+4+len(parts[j]) <= p2p.MaxBlockTxsPayloadSize {
			out = append(be.AppendUint32(out, j), parts[j]...)
			count++
		}
		prev = j
		b = b[12:]
	}
	be.PutUint32(out[64:], count)
	return out, nil
}

// ParseResponse checks the entries received against the ones requested and
// returns their bytes by index.
func ParseResponse(b []byte, hash p2p.Hash, list []Entry) (map[uint32][]byte, error) {
	if len(b) < 68 || len(b) > p2p.MaxBlockTxsPayloadSize || p2p.Hash(b[:64]) != hash {
		return nil, invalid
	}
	n := be.Uint32(b[64:])
	b = b[68:]
	if n == 0 || n > uint32(len(list)) || n > p2p.MaxRequestedTransactions {
		return nil, invalid
	}
	out := make(map[uint32][]byte, n)
	for range n {
		if len(b) < 4 {
			return nil, invalid
		}
		j := be.Uint32(b)
		b = b[4:]
		// Advance through the request. The response can skip entries but must
		// keep the order.
		for len(list) > 0 && list[0].Index < j {
			list = list[1:]
		}
		if len(list) == 0 || list[0].Index != j {
			return nil, invalid
		}
		_, k, e := transaction.DecodePrefix(b)
		if e != nil || p2p.ShortID(b[:k]) != list[0].ID {
			return nil, invalid
		}
		out[j] = b[:k:k]
		b = b[k:]
		list = list[1:]
	}
	if len(b) != 0 {
		return nil, invalid
	}
	return out, nil
}
