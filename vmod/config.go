// Package vmod is the bvpc overlay module: a topic manager for each
// network's control topic and the lookup service ls_bvpc, written to
// bcommon's engine-neutral contract (github.com/lightwebinc/bcommon/module)
// so that any Go overlay host that carries the adapter mounts it.
//
// The manager admits a carrier whose payload is a signed record envelope,
// by vrec.CheckCarrier, the same check a gateway makes. The index keeps one
// record a name and is rebuilt from a journal at start. The lookup service
// answers the five questions of package vlook with carriers and their
// sheets, so an asker checks each for itself.
//
// Configuration is read from the environment when the host calls the
// factory (docs/module.md): BVPC_NETWORKS, BVPC_STATE_DIR,
// BVPC_HEADERS_URL (OVERLAY_CHAIN_TRACKER_URL when that is a native
// source), BVPC_MIN_STAMP_SAT, the terms route's BVPC_LISTEN and BVPC_PAYEE_KEY,
// and the evidence validators BVPC_EVIDENCE_*. Every mistake is an error, and the host refuses to start.
package vmod

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/lightwebinc/bcommon/headers"
	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/termsroute"

	"github.com/lightwebinc/bvpc/evidence"
	"github.com/lightwebinc/bvpc/vlook"
	"github.com/lightwebinc/bvpc/vrec"
)

// Name is the module's name, as a host's module list names it.
const Name = "bvpc"

// DefaultMinStamp is the least face value of a record's stamp, in
// satoshis, when BVPC_MIN_STAMP_SAT is not set.
const DefaultMinStamp = 1

// Network is one network a host carries records for.
type Network struct {
	// Topic is the data topic's provable name, and ID its TopicID.
	Topic string
	ID    [32]byte
	// Carry is the name the control topic is carried under.
	Carry string
	// Proof is the data topic's ownership proof.
	Proof []byte
}

// NewNetwork checks a data topic's name and holds its ownership proof.
// The proof is checked against headers when the first record arrives.
func NewNetwork(topic string, proof []byte) (Network, error) {
	sheet, n, err := postage.ParseTopicName(topic)
	if err != nil {
		return Network{}, err
	}
	if len(proof) == 0 || len(proof) > vrec.MaxProof {
		return Network{}, fmt.Errorf("the ownership proof of %s is %d bytes, not 1 to %d", topic, len(proof), vrec.MaxProof)
	}
	id := postage.TopicID(sheet, n)
	return Network{Topic: topic, ID: id, Carry: vrec.CarryName(id), Proof: proof}, nil
}

// Config is the module's configuration.
type Config struct {
	Networks   []Network
	StateDir   string
	HeadersURL string
	// MinStamp is the least face value of a record's stamp, in satoshis.
	MinStamp uint64
	// Listen is the terms route's host:port; empty for none.
	Listen   string
	PayeeKey *ec.PrivateKey
	// Evidence names the RPKI validators that check a grant by evidence
	// kind 2 (BVPC_EVIDENCE_*). With none, every route under such a grant
	// is refused (no_validator).
	Evidence evidence.Settings
	// Verifier, when set, is used in place of the checker Evidence names
	// (a test's, or a host's own).
	Verifier vrec.GrantVerifier
}

// Classes are the lookup's questions as the terms route lists them. None
// has a price.
var Classes = func() []termsroute.PricedClass {
	out := make([]termsroute.PricedClass, len(vlook.Classes))
	for i, c := range vlook.Classes {
		out[i] = termsroute.PricedClass{Name: c, Free: true}
	}
	return out
}()

var (
	digits  = regexp.MustCompile(`^[0-9]+$`)
	payeeRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ParseNetworks parses BVPC_NETWORKS: a comma-separated list of
// <data topic name>=<path of its ownership proof>, each topic once.
func ParseNetworks(raw string) ([]Network, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("BVPC_NETWORKS is required: name each network this host carries as <data topic>=<ownership proof file>")
	}
	var out []Network
	for _, e := range strings.Split(raw, ",") {
		topic, path, ok := strings.Cut(strings.TrimSpace(e), "=")
		if !ok || !filepath.IsAbs(path) {
			return nil, fmt.Errorf("BVPC_NETWORKS: %q is not <data topic>=<absolute path>", e)
		}
		st, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("BVPC_NETWORKS: %w", err)
		}
		if st.Size() > vrec.MaxProof {
			return nil, fmt.Errorf("BVPC_NETWORKS: %s is over %d bytes", path, vrec.MaxProof)
		}
		proof, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("BVPC_NETWORKS: %w", err)
		}
		n, err := NewNetwork(topic, proof)
		if err != nil {
			return nil, fmt.Errorf("BVPC_NETWORKS: %w", err)
		}
		for _, x := range out {
			if x.Carry == n.Carry {
				return nil, fmt.Errorf("BVPC_NETWORKS: %s and %s are carried under one name, %s", x.Topic, n.Topic, n.Carry)
			}
		}
		out = append(out, n)
	}
	return out, nil
}

// ParseConfig reads the whole configuration through getenv.
func ParseConfig(getenv func(string) string) (*Config, error) {
	nets, err := ParseNetworks(getenv("BVPC_NETWORKS"))
	if err != nil {
		return nil, err
	}
	c := &Config{Networks: nets, StateDir: getenv("BVPC_STATE_DIR"), MinStamp: DefaultMinStamp}
	if c.StateDir == "" || !filepath.IsAbs(c.StateDir) {
		return nil, errors.New("BVPC_STATE_DIR is required: an absolute directory kept for the host's life, where the journal and the record of stamps used live")
	}
	if c.HeadersURL, err = headers.ModuleSource(getenv, "BVPC_HEADERS_URL"); err != nil {
		return nil, err
	}
	if v := strings.TrimSpace(getenv("BVPC_MIN_STAMP_SAT")); v != "" {
		n, err := strconv.ParseUint(v, 10, 63)
		if !digits.MatchString(v) || err != nil {
			return nil, fmt.Errorf("BVPC_MIN_STAMP_SAT: %q is not a whole number of satoshis", v)
		}
		c.MinStamp = n
	}
	if listen := strings.TrimSpace(getenv("BVPC_LISTEN")); listen != "" {
		h, p, err := net.SplitHostPort(listen)
		port, perr := strconv.Atoi(p)
		if err != nil || h == "" || perr != nil || !digits.MatchString(p) || port < 1 || port > 65535 {
			return nil, fmt.Errorf("BVPC_LISTEN: %q is not host:port", listen)
		}
		c.Listen = listen
	}
	if k := strings.TrimSpace(getenv("BVPC_PAYEE_KEY")); k != "" {
		if !payeeRE.MatchString(k) {
			return nil, errors.New("BVPC_PAYEE_KEY is not 64 lowercase hex characters")
		}
		b, _ := hex.DecodeString(k)
		c.PayeeKey, _ = ec.PrivateKeyFromBytes(b)
		if c.PayeeKey == nil {
			return nil, errors.New("BVPC_PAYEE_KEY is not a private key")
		}
	}
	if c.Evidence, err = evidence.SettingsFromEnv(getenv, "BVPC_"); err != nil {
		return nil, err
	}
	return c, nil
}
