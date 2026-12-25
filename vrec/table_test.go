package vrec

import (
	"bytes"
	"context"
	"testing"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

// TestTableVector holds the table writer to the vector of the independent
// generator: the body and the signed file, byte for byte.
func TestTableVector(t *testing.T) {
	g1, err := DecodeGrant(readHex(t, "grant.body.hex"))
	if err != nil {
		t.Fatal(err)
	}
	g2, err := DecodeGrant(readHex(t, "grant-border.body.hex"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := DecodeRoute(readHex(t, "route.body.hex"))
	if err != nil {
		t.Fatal(err)
	}
	// The order given is not the order written.
	tab := &Table{Network: netX, Sequence: 7, Issued: 1800000000, Expiry: 1900000000, Grants: []*Grant{g2, g1}, Routes: []*Route{r}}
	body, err := tab.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if want := readHex(t, "table.body.hex"); !bytes.Equal(body, want) {
		t.Fatalf("table body:\n%x\nwant\n%x", body, want)
	}
	w, _ := walletOf(t, 0x11)
	file, err := SignTable(context.Background(), w, "bvpc.test", tab)
	if err != nil {
		t.Fatal(err)
	}
	if want := readHex(t, "table.hex"); !bytes.Equal(file, want) {
		t.Fatalf("signed table:\n%x\nwant\n%x", file, want)
	}
}

// TestTableOfStaticFile takes bgateway's own static file, reads its grants
// and route records as single records, and writes the table again: the
// bytes are the ones bgateway signed.
func TestTableOfStaticFile(t *testing.T) {
	file := readHex(t, "static-v1.hex")
	f, err := record.Decode(file, MaxFile, 4, []byte(MagicEnvelope))
	if err != nil {
		t.Fatal(err)
	}
	// The file's signature verifies under the protocol [1, "ip gateway"]
	// (Parse reads record kinds only, so the envelope is built here).
	kind, _ := f.Uint(1, 1, 1)
	signed, _ := f.Bytes(2)
	signer, _ := f.BytesN(3, 33)
	sig, _ := f.Bytes(4)
	e := &Envelope{Kind: uint8(kind), Body: signed, Signature: sig} //nolint:gosec // 1
	copy(e.Signer[:], signer)
	if err := e.Verify(); err != nil {
		t.Fatalf("the static file's signature: %v", err)
	}
	body, _ := f.Bytes(2)
	tf, err := record.Decode(body, MaxFile, 6, []byte(MagicTable))
	if err != nil {
		t.Fatal(err)
	}
	tab := &Table{}
	net, _ := tf.BytesN(1, 32)
	copy(tab.Network[:], net)
	tab.Sequence, _ = tf.Uint(2, 1, 1<<62)
	tab.Issued, _ = tf.Uint(3, 0, 1<<62)
	tab.Expiry, _ = tf.Uint(4, 1, 1<<62)
	gs, _ := tf.Array(5, MaxGrants)
	rs, _ := tf.Array(6, MaxRoutes)
	for _, v := range gs {
		raw, _ := cbor.Encode(v)
		g, err := DecodeGrant(raw)
		if err != nil {
			t.Fatal(err)
		}
		tab.Grants = append(tab.Grants, g)
	}
	for _, v := range rs {
		raw, _ := cbor.Encode(v)
		r, err := DecodeRoute(raw)
		if err != nil {
			t.Fatal(err)
		}
		tab.Routes = append(tab.Routes, r)
	}
	got, err := tab.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("the table written again:\n%x\nbgateway's:\n%x", got, body)
	}
}

func TestTableRefuses(t *testing.T) {
	g, _ := DecodeGrant(readHex(t, "grant.body.hex"))
	for name, tab := range map[string]*Table{
		"no sequence":      {Network: netX, Issued: 1, Expiry: 2},
		"expiry not after": {Network: netX, Sequence: 1, Issued: 2, Expiry: 2},
		"another network":  {Network: netY, Sequence: 1, Issued: 1, Expiry: 2, Grants: []*Grant{g}},
		"one grant twice":  {Network: netX, Sequence: 1, Issued: 1, Expiry: 2, Grants: []*Grant{g, g}},
	} {
		if _, err := tab.Encode(); err == nil {
			t.Errorf("%s: written", name)
		}
	}
}
