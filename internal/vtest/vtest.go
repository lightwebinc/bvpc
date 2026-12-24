// Package vtest holds the fixtures this module's tests share: made-up
// keys, sheets of stamps proven in blocks a test chooses, a network with
// its ownership proof, and carriers of records. It is a test helper that
// lives outside a _test file so that several packages can share it. No
// binary imports it, and none of its keys is used for anything real.
package vtest

import (
	"bytes"
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/goldentest"
	bmodule "github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/postage"

	"github.com/lightwebinc/bvpc/vrec"
)

// Orig is the originator the fixtures' wallets are asked under.
const Orig = "bvpc.test"

// Stamps is how many stamps a fixture sheet holds.
const Stamps = 64

// Party is a signer with a sheet of record stamps: an owner or a gateway.
type Party struct {
	W  wallet.Interface
	ID [33]byte
	// Sheet is the party's sheet of record stamps, proven at Height; its
	// Merkle root is the sheet's own id.
	Sheet  *transaction.Transaction
	Height uint32
	next   uint32
}

// proven is a sheet of n outputs locked by lock, in a block of its own at
// height.
func proven(lock *script.Script, n int, height uint32) *transaction.Transaction {
	nowhere := chainhash.Hash(bytes.Repeat([]byte{byte(height)}, 32))
	tx := transaction.NewTransaction()
	tx.AddInput(&transaction.TransactionInput{SourceTXID: &nowhere, UnlockingScript: &script.Script{},
		SequenceNumber: transaction.MaxTxInSequenceNum})
	for range n {
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: lock})
	}
	return goldentest.Proven(tx, height)
}

// Sheet is a sheet of n stamps locked by lock, proven in a block of its own
// at height: what a home that mints record stamps holds.
func Sheet(lock *script.Script, n int, height uint32) *transaction.Transaction {
	return proven(lock, n, height)
}

// NewParty makes the signer of a seed with a sheet of record stamps
// proven at height. Each seed and each height is used once in a test.
func NewParty(t testing.TB, seed byte, height uint32) *Party {
	t.Helper()
	k, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{seed}, 32))
	w, err := wallet.NewCompletedProtoWallet(k)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := carrier.FundingLock(context.Background(), w, Orig, vrec.Params())
	if err != nil {
		t.Fatal(err)
	}
	p := &Party{W: w, Sheet: proven(lock, Stamps, height), Height: height}
	copy(p.ID[:], k.PubKey().Compressed())
	return p
}

// Envelope signs a record as the party.
func (p *Party) Envelope(t testing.TB, r vrec.Record) []byte {
	t.Helper()
	env, err := vrec.Sign(context.Background(), p.W, Orig, r)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// Carry signs a record as the party and returns its stamp proof on the
// party's next stamp.
func (p *Party) Carry(t testing.TB, r vrec.Record) []byte {
	t.Helper()
	return p.CarryEnvelope(t, p.Envelope(t, r))
}

// CarryEnvelope returns the stamp proof of any payload on the party's next
// stamp, as a writer outside this module could make it.
func (p *Party) CarryEnvelope(t testing.TB, env []byte) []byte {
	t.Helper()
	if p.next >= Stamps {
		t.Fatal("vtest: the sheet is used up")
	}
	tx, err := carrier.Mint(context.Background(), p.W, Orig, vrec.Params(), env, p.Sheet, p.next)
	if err != nil {
		t.Fatal(err)
	}
	p.next++
	b, err := tx.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Net is a network: a provable data topic and its ownership proof.
type Net struct {
	Topic string
	ID    [32]byte
	Proof []byte
	// Sheet is the topic's sheet of topic interest stamps, proven at
	// Height.
	Sheet  *transaction.Transaction
	Height uint32
}

// NewNet makes topic n of a sheet of topic interest stamps the owner mints
// at height, and the proof that the owner owns it.
func NewNet(t testing.TB, owner *Party, n, height uint32) *Net {
	t.Helper()
	ctx := context.Background()
	door, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{0xd0}, 32))
	var kid [16]byte
	kid[0] = byte(height)
	lock, err := carrier.FundingLock(ctx, owner.W, Orig, postage.OwnerParams(kid, door.PubKey()))
	if err != nil {
		t.Fatal(err)
	}
	sheet := proven(lock, 2, height)
	proof, err := postage.MintOwner(ctx, owner.W, Orig, kid, door.PubKey(), sheet, 0, n)
	if err != nil {
		t.Fatal(err)
	}
	id := *sheet.TxID()
	return &Net{Topic: postage.TopicName(id, n), ID: postage.TopicID(id, n), Proof: proof, Sheet: sheet, Height: height}
}

// Roots are the block roots of the fixtures given (*Party and *Net), by
// height, for a header source.
func Roots(fixtures ...any) map[uint32]chainhash.Hash {
	out := map[uint32]chainhash.Hash{}
	for _, f := range fixtures {
		switch v := f.(type) {
		case *Party:
			out[v.Height] = *v.Sheet.TxID()
		case *Net:
			out[v.Height] = *v.Sheet.TxID()
		}
	}
	return out
}

// Tracker is a chain tracker that holds the fixtures' blocks, with its tip
// at 1000.
func Tracker(fixtures ...any) *goldentest.Tracker {
	tr := &goldentest.Tracker{Roots: map[uint32]string{}, Tip: 1000}
	for h, r := range Roots(fixtures...) {
		tr.Roots[h] = r.String()
	}
	return tr
}

// Host records a module's metrics and logs.
type Host struct {
	mu       sync.Mutex
	counters map[string]float64
	Logs     []string
}

// NewHost makes a recording host.
func NewHost() *Host { return &Host{counters: map[string]float64{}} }

func key(name string, labels map[string]string) string {
	k := name
	for _, l := range []string{"reason", "kind", "decision", "why"} {
		if v, ok := labels[l]; ok {
			k += " " + l + "=" + v
		}
	}
	return k
}

// Log implements module.Host.
func (h *Host) Log(msg string, _ map[string]any) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.Logs = append(h.Logs, msg)
}

// Metrics implements module.Host.
func (h *Host) Metrics() bmodule.Metrics { return h }

// Inc implements module.Metrics.
func (h *Host) Inc(name string, labels map[string]string, by float64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.counters[key(name, labels)] += by
}

// Preset implements module.Metrics.
func (h *Host) Preset(name string, labels map[string]string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.counters[key(name, labels)] += 0
}

// Gauge implements module.Metrics.
func (h *Host) Gauge(string, func() float64) {}

// Count is a counter's value; the label is "reason=lower_sequence" and
// the like, or "" for none.
func (h *Host) Count(name, label string) float64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	if label != "" {
		name += " " + label
	}
	return h.counters[name]
}

// Has reports whether a counter series exists.
func (h *Host) Has(name, label string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if label != "" {
		name += " " + label
	}
	_, ok := h.counters[name]
	return ok
}

// Now is the clock the fixtures' records are written for.
var Now = time.Unix(1_800_000_000, 0)

// Later is an expiry an hour after Now, and Past one an hour before it.
const (
	Later = 1_800_003_600
	Past  = 1_799_996_400
)

// Grant is the owner's grant of one prefix to a gateway.
func Grant(net [32]byte, member [33]byte, prefix string, maxLen int, seq, expiry uint64) *vrec.Grant {
	return &vrec.Grant{Network: net, Member: member, Prefixes: []vrec.Prefix{{Prefix: netip.MustParsePrefix(prefix), MaxLen: maxLen}},
		Role: vrec.RoleGateway, Evidence: vrec.EvidenceGrant, Expiry: expiry, Sequence: seq}
}

// Route is a gateway's route record for one prefix, by its grant.
func Route(net [32]byte, gateway [33]byte, prefix string, seq, expiry uint64) *vrec.Route {
	return &vrec.Route{Network: net, Gateway: gateway, Prefixes: []vrec.Prefix{{Prefix: netip.MustParsePrefix(prefix)}},
		Locators:   []vrec.Locator{{Addr: netip.MustParseAddrPort("[2001:db8:ffff::a]:8750"), Priority: 1, Weight: 1, Transport: vrec.TransportLink}},
		Preference: vrec.DefaultPreference, Authority: []vrec.Authority{{Kind: vrec.EvidenceGrant}}, Expiry: expiry, Sequence: seq}
}

// Peering is a network's peering record about a peer: one prefix of the
// peer it accepts, one of its own it opens (none when export is ""), and
// one border gateway.
func Peering(net, peer [32]byte, imp, export string, border [33]byte, seq, expiry uint64) *vrec.Peering {
	p := &vrec.Peering{Network: net, Peer: peer, Import: []vrec.Prefix{{Prefix: netip.MustParsePrefix(imp), MaxLen: 64}},
		Borders: [][33]byte{border}, Expiry: expiry, Sequence: seq}
	if export != "" {
		p.Export = []vrec.Prefix{{Prefix: netip.MustParsePrefix(export), MaxLen: 64}}
	}
	return p
}

// Transit is a transit station's record under a transit topic: one
// locator, the customer relation, and terms.
func Transit(topic [32]byte, station [33]byte, seq, expiry uint64) *vrec.Transit {
	return &vrec.Transit{Topic: topic, Station: station,
		Locators:  []vrec.Locator{{Addr: netip.MustParseAddrPort("[2001:db8:fffe::1]:8750"), Priority: 1, Weight: 1, Transport: vrec.TransportLink}},
		Relations: []uint8{vrec.RelationCustomer}, Terms: vrec.Terms{Endpoint: "https://transit.example/channel"},
		Expiry: expiry, Sequence: seq}
}

// NetworkRecord is a network's record.
func NetworkRecord(n *Net, seq, expiry uint64) *vrec.Network {
	sheet, _, _ := postage.ParseTopicName(n.Topic)
	return &vrec.Network{Network: n.ID, ControlTopic: postage.TopicName(sheet, 7), Group: vrec.Group{Hall: "bvpc_abcdefghij"},
		SizeLimit: 1280, Period: 3600, Expiry: expiry, Sequence: seq}
}

// CarryOn is CarryEnvelope on a stamp the caller chooses, to use one stamp
// twice.
func (p *Party) CarryOn(t testing.TB, env []byte, vout uint32) []byte {
	t.Helper()
	next := p.next
	p.next = vout
	b := p.CarryEnvelope(t, env)
	p.next = next
	return b
}
