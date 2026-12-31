// Encoding, reconstruction and rejection of altered compact blocks.

package compact

import (
	"bytes"
	"errors"
	"galben.org/node/internal/block"
	"galben.org/node/internal/identity"
	"galben.org/node/internal/monetary"
	"galben.org/node/internal/p2p"
	"galben.org/node/internal/transaction"
	"io"
	"testing"
)

// Decode decodes an announcement with the compiled rules.
func Decode(b []byte) (*Candidate, error) {
	return DecodeWithRules(b, block.DefaultRules())
}

// Assemble rebuilds the block with the compiled rules.
func (c *Candidate) Assemble(chain [32]byte) ([]byte, error) {
	return c.AssembleWithRules(chain, block.DefaultRules())
}

func TestShortAndPages(t *testing.T) {
	h := block.Header{Version: 1, Height: 20, TransactionCount: 20000}
	id, _ := h.Hash()
	b, _ := h.MarshalBinary()
	raw := append([]byte{p2p.CompactModeShort}, id[:]...)
	raw = append(raw, b...)
	raw = append(raw, make([]byte, identity.SignatureSize+8*20000)...)
	c, e := Decode(raw)
	if e != nil || len(c.Missing) != 20000 || len(raw) != 167633 {
		t.Fatal(e)
	}
	if _, e := Decode(append(raw, 0)); e == nil {
		t.Fatal("trailing bytes")
	}
	amount, _ := monetary.ParseGLB("1")
	tx, e := transaction.NewBlockSubsidy(transaction.Recipient{RecipientAddress: identity.Address{1}, Amount: amount})
	if e != nil {
		t.Fatal(e)
	}
	p, e := transaction.Marshal(tx)
	if e != nil {
		t.Fatal(e)
	}
	parts := [][]byte{p, p}
	key := p2p.ShortID(p)
	list := []Entry{{0, key}, {1, key}}
	resp, e := Respond(Request(id, list), parts)
	if e != nil {
		t.Fatal(e)
	}
	if got, e := ParseResponse(resp, id, list); e != nil || len(got) != 2 {
		t.Fatal(e)
	}
	if _, e := ParseResponse(resp, id, list[:1]); e == nil {
		t.Fatal("unexpected position")
	}
	if _, e := Respond(Request(id, []Entry{{1, key}, {0, key}}), parts); e == nil {
		t.Fatal("unordered")
	}
	resp[len(resp)-1] ^= 1
	if _, e := ParseResponse(resp, id, list); e == nil {
		t.Fatal("wrong short ID")
	}
}

// Mutate only the unsigned data. A random header would never match its hash.
func FuzzCompact(f *testing.F) {
	raw := testFrame(testBody())
	wire := must(Encode(raw))
	parts := must(Split(raw))
	c := must(Decode(wire))
	list, hash := c.Missing, c.Block.Hash
	request := Request(hash, list)
	const (
		arbitrary = iota
		announced
		requested
		returned
		kinds
	)
	for _, b := range [][]byte{nil, {2}, wire, request, must(Respond(request, parts))} {
		f.Add(byte(arbitrary), byte(0), b)
	}
	for _, mode := range []byte{p2p.CompactModeMixed, p2p.CompactModeShort} {
		f.Add(byte(announced), mode, wire[p2p.CompactBlockPrefixSize:])
	}
	f.Add(byte(announced), byte(p2p.CompactModeShort), shortIDs(parts))
	for _, l := range [][]Entry{list, list[:1], {list[1], list[0]}, {{list[0].Index, p2p.Short{}}}} {
		f.Add(byte(requested), byte(0), Request(hash, l)[len(hash):])
	}
	for _, l := range [][]Entry{list, list[1:2]} {
		f.Add(byte(returned), byte(0), must(Respond(Request(hash, l), parts))[len(hash):])
	}
	f.Fuzz(func(t *testing.T, kind, mode byte, b []byte) {
		switch kind % kinds {
		case arbitrary:
			Decode(b)
			Respond(b, parts)
			ParseResponse(b, hash, list)
		case announced:
			b = bytes.Join([][]byte{{mode}, wire[1:p2p.CompactBlockPrefixSize], b}, nil)
			c, err := Decode(b)
			if err != nil {
				if c != nil {
					t.Fatal("partial candidate")
				}
				return
			}
			for _, e := range c.Missing {
				if c.Parts[e.Index] != nil {
					t.Fatal("abbreviated an embedded transaction")
				}
				c.Parts[e.Index] = parts[e.Index]
			}
			got, err := c.Assemble(testChain)
			if err != nil {
				if got != nil {
					t.Fatal("partial frame")
				}
				return
			}
			if !bytes.Equal(got, raw) || !bytes.Equal(b, wire) {
				t.Fatal("accepted another encoding")
			}
		case requested:
			b = append(bytes.Clone(hash[:]), b...)
			got, err := Respond(b, parts)
			if err != nil {
				if got != nil {
					t.Fatal("partial response")
				}
				return
			}
			var l []Entry
			for e := b[68:]; len(e) > 0; e = e[12:] {
				l = append(l, Entry{be.Uint32(e), p2p.Short(e[4:12])})
			}
			m, err := ParseResponse(got, hash, l)
			if err != nil || len(m) != len(l) {
				t.Fatal("unreadable response", err)
			}
			for i, p := range m {
				if !bytes.Equal(p, parts[i]) {
					t.Fatal("wrong transaction", i)
				}
			}
		case returned:
			m, err := ParseResponse(append(bytes.Clone(hash[:]), b...), hash, list)
			if err != nil {
				if m != nil {
					t.Fatal("partial result")
				}
				return
			}
			if len(m) == 0 {
				t.Fatal("empty response")
			}
			for i, p := range m {
				if int(i) >= len(parts) || c.Parts[i] != nil || !bytes.Equal(p, parts[i]) {
					t.Fatal("transaction not requested", i)
				}
			}
		}
	})
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// Exercise the wire format independently of contextual balances and PoAS.
func TestTwentyThousandEntries(t *testing.T) {
	if testing.Short() {
		t.Skip("large frame")
	}
	key := must(identity.GenerateKey())
	chain := block.ChainID{1}
	amount := must(monetary.ParseGLB("1"))
	fee := must(monetary.ParseGLB("0.00001"))
	to := transaction.Recipient{RecipientAddress: identity.Address{2}, Amount: amount}
	b := block.Block{Header: block.Header{Version: 1, Height: 20, TransactionCount: 20000, PublicKey: key.PublicKey(), Timestamp: 300, ActivationTimestamp: 600}}
	b.Body = block.Body{must(transaction.NewBlockSubsidy(to)), must(transaction.NewFeePayment(to))}
	for i := range 80 {
		dep := must(transaction.NewStakeDeposit(key.PublicKey(), amount, fee))
		dep.Signature[0] = byte(i)
		b.Body = append(b.Body, dep)
	}
	for i := len(b.Body); i < 20000; i++ {
		var source p2p.ID
		be.PutUint64(source[:], uint64(i))
		b.Body = append(b.Body, must(transaction.NewGenesisWithdrawal(300, 100, source, to)))
	}
	ctx := b.Header.Context(chain)
	b.Header.MerkleRoot = must(b.Body.MerkleRoot(&ctx))
	if e := b.Sign(chain, key); e != nil {
		t.Fatal(e)
	}
	raw := must(b.MarshalBinary())
	parts := must(Split(raw))
	payload := must(Encode(raw))
	c := must(Decode(payload))
	if !c.Short || len(payload) != 167633 {
		t.Fatal("short mode not selected")
	}
	pages := 0
	for i := 0; i < len(c.Missing); i += p2p.MaxRequestedTransactions {
		list := c.Missing[i:min(i+p2p.MaxRequestedTransactions, len(c.Missing))]
		data := must(Respond(Request(b.Hash, list), parts))
		entries := must(ParseResponse(data, b.Hash, list))
		for j, b := range entries {
			c.Parts[j] = b
		}
		pages++
	}
	if pages != 79 || !bytes.Equal(must(c.Assemble(chain)), raw) {
		t.Fatal("reassembly mismatch")
	}
}

// A fixed key keeps the block hash and body identical in every fuzz worker.
var testKey = identity.NewKeyFromSeed([identity.SeedSize]byte{1})
var testChain = block.ChainID{1}
var testRecipient = transaction.Recipient{RecipientAddress: identity.Address{2}, Amount: must(monetary.ParseGLB("1"))}
var testFee = must(monetary.ParseGLB("0.00001"))

func rewards() block.Body {
	return block.Body{must(transaction.NewBlockSubsidy(testRecipient)), must(transaction.NewFeePayment(testRecipient))}
}
func deposit(i int) transaction.Transaction {
	tx := must(transaction.NewStakeDeposit(testKey.PublicKey(), testRecipient.Amount, testFee))
	be.PutUint32(tx.Signature[:], uint32(i))
	return tx
}
func transfer(i int) transaction.Transaction {
	tx := must(transaction.NewTransfer(300, 100, testKey.PublicKey(), testRecipient, testFee))
	be.PutUint32(tx.Signature[:], uint32(i))
	return tx
}
func withdrawal(i int) transaction.Transaction {
	var source p2p.ID
	be.PutUint64(source[:], uint64(i))
	return must(transaction.NewGenesisWithdrawal(300, 100, source, testRecipient))
}

// testBody has stake deposits at positions 3 and 6.
func testBody() block.Body {
	return append(rewards(), withdrawal(1), deposit(1), transfer(1), withdrawal(2), deposit(2), withdrawal(3))
}
func testFrame(body block.Body) []byte {
	b := block.Block{Header: block.Header{Version: 1, Height: 20, TransactionCount: uint32(len(body)), PublicKey: testKey.PublicKey(), Timestamp: 300, ActivationTimestamp: 600}, Body: body}
	ctx := b.Header.Context(testChain)
	b.Header.MerkleRoot = must(b.Body.MerkleRoot(&ctx))
	if e := b.Sign(testChain, testKey); e != nil {
		panic(e)
	}
	return must(b.MarshalBinary())
}
func shortIDs(parts [][]byte) (out []byte) {
	for _, p := range parts {
		id := p2p.ShortID(p)
		out = append(out, id[:]...)
	}
	return
}
func fill(t *testing.T, c *Candidate, parts [][]byte) {
	t.Helper()
	for i := 0; i < len(c.Missing); i += p2p.MaxRequestedTransactions {
		list := c.Missing[i:min(i+p2p.MaxRequestedTransactions, len(c.Missing))]
		got := must(ParseResponse(must(Respond(Request(c.Block.Hash, list), parts)), c.Block.Hash, list))
		if len(got) != len(list) {
			t.Fatal("incomplete page", len(got))
		}
		for _, e := range list {
			if !bytes.Equal(got[e.Index], parts[e.Index]) {
				t.Fatal("wrong transaction", e.Index)
			}
			c.Parts[e.Index] = got[e.Index]
		}
	}
}

func TestMixedRoundTrip(t *testing.T) {
	raw := testFrame(testBody())
	parts := must(Split(raw))
	wire := must(Encode(raw))
	c := must(Decode(wire))
	if wire[0] != p2p.CompactModeMixed || c.Short || len(c.Parts) != len(parts) || c.Block.Hash != p2p.Hash(raw[:64]) {
		t.Fatal("mixed mode not selected")
	}
	var missing []Entry
	for i, p := range parts {
		if p2p.Individual(p[1]) {
			missing = append(missing, Entry{uint32(i), p2p.ShortID(p)})
			p = nil
		}
		if !bytes.Equal(c.Parts[i], p) {
			t.Fatal("embedded transaction", i)
		}
	}
	if len(missing) != 4 || len(c.Missing) != len(missing) {
		t.Fatal("missing entries", len(c.Missing))
	}
	for i, e := range missing {
		if c.Missing[i] != e {
			t.Fatal("missing entry", i, c.Missing[i])
		}
	}
	fill(t, c, parts)
	if !bytes.Equal(must(c.Assemble(testChain)), raw) {
		t.Fatal("reassembly mismatch")
	}
}

func TestModeBoundary(t *testing.T) {
	const deposits = 71
	const embedded = p2p.CompactBlockPrefixSize + 4 + 2*(4+transaction.RewardPaymentSize) + deposits*(4+transaction.StakeDepositSize)
	const limit = (p2p.MaxGossipPayloadSize - embedded) / p2p.ShortTransactionIDSize
	if embedded+limit*p2p.ShortTransactionIDSize != p2p.MaxGossipPayloadSize {
		t.Fatal("fixture does not reach the limit")
	}
	body := rewards()
	for i := range deposits {
		body = append(body, deposit(i))
	}
	for i := range limit - 1 {
		body = append(body, withdrawal(i))
	}
	for n := limit - 1; n <= limit+1; n++ {
		raw := testFrame(body)
		parts := must(Split(raw))
		wire := must(Encode(raw))
		size := embedded + n*p2p.ShortTransactionIDSize
		if n > limit {
			size = p2p.CompactBlockPrefixSize + len(parts)*p2p.ShortTransactionIDSize
		}
		c := must(Decode(wire))
		if c.Short != (n > limit) || len(wire) != size {
			t.Fatal("mode or size", n, c.Short, len(wire))
		}
		fill(t, c, parts)
		if !bytes.Equal(must(c.Assemble(testChain)), raw) {
			t.Fatal("reassembly mismatch", n)
		}
		if n <= limit {
			c = must(Decode(bytes.Join([][]byte{{p2p.CompactModeShort}, wire[1:p2p.CompactBlockPrefixSize], shortIDs(parts)}, nil)))
			fill(t, c, parts)
			if got, e := c.Assemble(testChain); got != nil || e != p2p.ErrInvalid {
				t.Fatal("short mode below the limit", n, e)
			}
		}
		body = append(body, withdrawal(n))
	}
}

func TestInvalidAnnouncements(t *testing.T) {
	type part struct {
		index uint32
		tx    transaction.Transaction
	}
	active := block.DefaultRules().StakeActivationHeight
	body := testBody()
	// Recompute the header hash and supply every short ID that the decoder
	// expects, so each case only violates the named rule.
	announce := func(h block.Header, count int, list ...part) []byte {
		id := must(h.Hash())
		b := append([]byte{p2p.CompactModeMixed}, id[:]...)
		b = append(b, must(h.MarshalBinary())...)
		b = append(b, make([]byte, identity.SignatureSize)...)
		b = be.AppendUint32(b, uint32(count))
		used := map[uint32]bool{}
		for _, p := range list {
			b = append(be.AppendUint32(b, p.index), must(transaction.Marshal(p.tx))...)
			used[p.index] = true
		}
		return append(b, make([]byte, 8*(int(h.TransactionCount)-len(used)))...)
	}
	h := block.Header{Version: 1, Height: active, TransactionCount: uint32(len(body))}
	early, genesis, empty, large := h, h, h, h
	early.Height--
	genesis.Height = 0
	empty.TransactionCount = 1
	large.TransactionCount = block.MaxTransactionsPerBlock + 1
	subsidy, fee, first, second := part{0, body[0]}, part{1, body[1]}, part{3, body[3]}, part{6, body[6]}
	valid := announce(h, 4, subsidy, fee, first, second)
	for name, b := range map[string][]byte{"stake": valid, "one deposit": announce(h, 3, subsidy, fee, first), "before stake activation": announce(early, 2, subsidy, fee)} {
		if _, e := Decode(b); e != nil {
			t.Fatal(name, e)
		}
	}
	hash, version, mode := bytes.Clone(valid), bytes.Clone(valid), bytes.Clone(valid)
	hash[1] ^= 1
	version[65]++
	mode[0] = 3
	for name, b := range map[string][]byte{
		"empty":                    nil,
		"truncated prefix":         valid[:p2p.CompactBlockPrefixSize-1],
		"missing count":            valid[:p2p.CompactBlockPrefixSize+3],
		"missing index":            valid[:p2p.CompactBlockPrefixSize+4+3],
		"missing short ID":         valid[:len(valid)-1],
		"trailing byte":            append(bytes.Clone(valid), 0),
		"message size":             append(bytes.Clone(valid), make([]byte, p2p.MaxGossipPayloadSize)...),
		"mode":                     mode,
		"header hash":              hash,
		"header version":           version,
		"genesis":                  announce(genesis, 4, subsidy, fee, first, second),
		"one transaction":          announce(empty, 1, subsidy),
		"transaction count":        announce(large, 4, subsidy, fee, first, second),
		"one embedded transaction": announce(early, 1, subsidy),
		"embedded count":           announce(h, len(body)+1, subsidy, fee, first, second),
		"mandatory deposit":        announce(h, 2, subsidy, fee),
		"repeated index":           announce(h, 4, subsidy, fee, first, first),
		"decreasing index":         announce(h, 4, subsidy, fee, second, first),
		"index out of range":       announce(h, 3, subsidy, fee, part{uint32(len(body)), body[3]}),
		"first position":           announce(early, 2, part{1, body[0]}, part{2, body[1]}),
		"second position":          announce(h, 3, subsidy, part{2, body[1]}, first),
		"first type":               announce(h, 3, part{0, body[1]}, fee, first),
		"second type":              announce(h, 3, subsidy, part{1, body[0]}, first),
		"individual type":          announce(h, 4, subsidy, fee, part{2, body[2]}, first),
	} {
		if c, e := Decode(b); c != nil || e != p2p.ErrInvalid {
			t.Fatal(name, e)
		}
	}
	malformed := bytes.Clone(valid)
	malformed[p2p.CompactBlockPrefixSize+4+4]++
	if c, e := Decode(malformed); c != nil || e != transaction.ErrFormat {
		t.Fatal("embedded transaction", e)
	}
}

func TestAssembleRejects(t *testing.T) {
	raw := testFrame(testBody())
	parts := must(Split(raw))
	wire := must(Encode(raw))
	prefix := wire[1:p2p.CompactBlockPrefixSize]
	assemble := func(b []byte) ([]byte, error) {
		c := must(Decode(b))
		for _, e := range c.Missing {
			c.Parts[e.Index] = parts[e.Index]
		}
		return c.Assemble(testChain)
	}
	if got, e := assemble(wire); e != nil || !bytes.Equal(got, raw) {
		t.Fatal("control", e)
	}
	altered, payment := bytes.Clone(wire), bytes.Clone(wire)
	altered[len(altered)-1] ^= 1
	payment[p2p.CompactBlockPrefixSize+4+4+transaction.PrefixSize] ^= 1
	// Abbreviate the deposit at position 6, which mixed mode must embed.
	hidden := bytes.Join([][]byte{{p2p.CompactModeMixed}, prefix, {0, 0, 0, 3}}, nil)
	var rest [][]byte
	for i, p := range parts {
		if i == 0 || i == 1 || i == 3 {
			hidden = append(be.AppendUint32(hidden, uint32(i)), p...)
		} else {
			rest = append(rest, p)
		}
	}
	hidden = append(hidden, shortIDs(rest)...)
	for name, b := range map[string][]byte{
		"mode":                bytes.Join([][]byte{{p2p.CompactModeShort}, prefix, shortIDs(parts)}, nil),
		"short ID":            altered,
		"embedded payment":    payment,
		"abbreviated deposit": hidden,
	} {
		if got, e := assemble(b); got != nil || e == nil {
			t.Fatal(name)
		}
	}
	c := must(Decode(wire))
	if got, e := c.Assemble(testChain); got != nil || e != p2p.ErrInvalid {
		t.Fatal("missing part", e)
	}
	fill(t, c, parts)
	if got, e := c.Assemble(block.ChainID{2}); got != nil || e == nil {
		t.Fatal("wrong chain")
	}
	rules := block.DefaultRules()
	rules.MaxBlockSize = len(raw)
	if got, e := c.AssembleWithRules(testChain, rules); e != nil || !bytes.Equal(got, raw) {
		t.Fatal("maximum block size", e)
	}
	rules.MaxBlockSize--
	if got, e := c.AssembleWithRules(testChain, rules); got != nil || e != p2p.ErrInvalid {
		t.Fatal("oversized block", e)
	}
}

func TestRequestErrors(t *testing.T) {
	part := must(transaction.Marshal(withdrawal(1)))
	other := must(transaction.Marshal(withdrawal(2)))
	id := p2p.ShortID(part)
	parts := make([][]byte, p2p.MaxRequestedTransactions+1)
	list := make([]Entry, len(parts))
	for i := range parts {
		parts[i] = part
		list[i] = Entry{uint32(i), id}
	}
	hash := p2p.Hash{1}
	full := Request(hash, list[:p2p.MaxRequestedTransactions])
	page := must(Respond(full, parts))
	if got, e := ParseResponse(page, hash, list[:p2p.MaxRequestedTransactions]); e != nil || len(got) != p2p.MaxRequestedTransactions {
		t.Fatal("maximum page", len(got), e)
	}
	for name, tc := range map[string]struct {
		b    []byte
		want error
	}{
		"empty":              {nil, p2p.ErrInvalid},
		"no entries":         {Request(hash, nil), p2p.ErrInvalid},
		"page limit":         {Request(hash, list), p2p.ErrLimit},
		"truncated":          {full[:len(full)-1], p2p.ErrInvalid},
		"trailing byte":      {append(bytes.Clone(full), 0), p2p.ErrInvalid},
		"index out of range": {Request(hash, []Entry{{uint32(len(parts)), id}}), p2p.ErrInvalid},
		"repeated index":     {Request(hash, []Entry{{1, id}, {1, id}}), p2p.ErrInvalid},
		"decreasing index":   {Request(hash, []Entry{{2, id}, {1, id}}), p2p.ErrInvalid},
		"first short ID":     {Request(hash, []Entry{{0, p2p.ShortID(other)}, {1, id}}), ErrMismatch},
		"last short ID":      {Request(hash, []Entry{{0, id}, {1, p2p.ShortID(other)}}), ErrMismatch},
	} {
		if got, e := Respond(tc.b, parts); got != nil || e != tc.want {
			t.Fatal(name, e)
		}
	}
	if errors.Is(ErrMismatch, p2p.ErrInvalid) {
		t.Fatal("mismatch reported as a malformed request")
	}
	// A peer can return any ordered subset.
	list = list[:4]
	response := func(count int, indices ...uint32) []byte {
		b := be.AppendUint32(bytes.Clone(hash[:]), uint32(count))
		for _, i := range indices {
			b = append(be.AppendUint32(b, i), part...)
		}
		return b
	}
	got, e := ParseResponse(response(2, 1, 3), hash, list)
	if e != nil || len(got) != 2 || !bytes.Equal(got[1], part) || !bytes.Equal(got[3], part) {
		t.Fatal("partial response", len(got), e)
	}
	valid := response(2, 1, 3)
	wrong := bytes.Clone(valid)
	copy(wrong[len(wrong)-len(other):], other)
	for name, b := range map[string][]byte{
		"empty":            nil,
		"no entries":       response(0),
		"more entries":     response(5, 0, 1, 2, 3, 4),
		"hash":             append([]byte{2}, valid[1:]...),
		"repeated index":   response(2, 1, 1),
		"decreasing index": response(2, 3, 1),
		"unrequested":      response(1, 4),
		"truncated":        valid[:len(valid)-1],
		"missing entry":    response(3, 1, 3),
		"trailing byte":    append(bytes.Clone(valid), 0),
		"short ID":         wrong,
	} {
		if got, e := ParseResponse(b, hash, list); got != nil || e != p2p.ErrInvalid {
			t.Fatal(name, e)
		}
	}
}

func TestSplitFraming(t *testing.T) {
	raw := testFrame(testBody())
	parts := must(Split(raw))
	offset := 64 + block.HeaderSize
	for i, p := range parts {
		if !bytes.Equal(p, must(transaction.Marshal(testBody()[i]))) || cap(p) != len(p) || &p[0] != &raw[offset] {
			t.Fatal("transaction", i)
		}
		offset += len(p)
	}
	end := len(raw) - identity.SignatureSize
	recount := func(n uint32) []byte {
		var h block.Header
		if e := h.UnmarshalBinary(raw[64 : 64+block.HeaderSize]); e != nil {
			t.Fatal(e)
		}
		h.TransactionCount = n
		return bytes.Join([][]byte{raw[:64], must(h.MarshalBinary()), raw[64+block.HeaderSize:]}, nil)
	}
	n := uint32(len(parts))
	for name, tc := range map[string]struct {
		b    []byte
		want error
	}{
		"empty":             {nil, p2p.ErrInvalid},
		"truncated body":    {bytes.Join([][]byte{raw[:end-1], raw[end:]}, nil), io.ErrUnexpectedEOF},
		"trailing byte":     {bytes.Join([][]byte{raw[:end], {0}, raw[end:]}, nil), p2p.ErrInvalid},
		"fewer entries":     {recount(n - 1), p2p.ErrInvalid},
		"more entries":      {recount(n + 1), io.ErrUnexpectedEOF},
		"one entry":         {recount(1), p2p.ErrInvalid},
		"transaction limit": {recount(block.MaxTransactionsPerBlock + 1), p2p.ErrInvalid},
	} {
		if got, e := Split(tc.b); got != nil || e != tc.want {
			t.Fatal(name, e)
		}
		if got, e := Encode(tc.b); got != nil || e != tc.want {
			t.Fatal("encoded", name, e)
		}
	}
}

func BenchmarkSplit(b *testing.B) {
	body := append(rewards(), deposit(1))
	for i := range 2000 {
		body = append(body, transfer(i))
	}
	raw := testFrame(body)
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	for b.Loop() {
		if _, e := Split(raw); e != nil {
			b.Fatal(e)
		}
	}
}
