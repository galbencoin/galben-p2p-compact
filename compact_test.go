package compact

import (
	"bytes"
	"galben.org/node/internal/block"
	"galben.org/node/internal/identity"
	"galben.org/node/internal/monetary"
	"galben.org/node/internal/p2p"
	"galben.org/node/internal/transaction"
	"testing"
)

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
func FuzzCompact(f *testing.F) {
	f.Add([]byte{2})
	f.Fuzz(func(t *testing.T, b []byte) { Decode(b); Respond(b, nil); ParseResponse(b, p2p.Hash{}, nil) })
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
	for i := 0; i < len(c.Missing); i += 256 {
		list := c.Missing[i:min(i+256, len(c.Missing))]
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
