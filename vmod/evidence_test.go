package vmod

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/lightwebinc/bvpc/evidence"
	"github.com/lightwebinc/bvpc/evidence/evtest"
	"github.com/lightwebinc/bvpc/internal/vtest"
	"github.com/lightwebinc/bvpc/vlook"
	"github.com/lightwebinc/bvpc/vrec"
)

// kind2Grant is the owner's grant of 2001:db8:a::/48 to the rig's gateway
// by evidence kind 2, with evidence for the gateway's key.
func (r *rig) kind2Grant(seq uint64) *vrec.Grant { return r.kind2GrantFor(seq, r.gw.ID) }

// kind2GrantFor is kind2Grant with evidence that binds key.
func (r *rig) kind2GrantFor(seq uint64, key [33]byte) *vrec.Grant {
	r.t.Helper()
	g := r.grant(seq, vtest.Later)
	ev, err := evtest.Kind2(key, 64500, []vrec.Prefix{{Prefix: netip.MustParsePrefix("2001:db8:a::/48")}},
		vtest.Now.Add(-time.Hour), vtest.Now.Add(24*time.Hour))
	if err != nil {
		r.t.Fatal(err)
	}
	g.Evidence, g.EvidenceData, g.AS, g.HasAS = vrec.EvidenceAttestation, ev, 64500, true
	return g
}

// TestEvidenceKind2: a route under a grant by kind 2 is taken when the
// host's validators accept its evidence, and refused (evidence_rsc) with
// no validator configured, or when a validator refuses.
func TestEvidenceKind2(t *testing.T) {
	route := "2001:db8:a:1::/64"
	t.Run("accepted", func(t *testing.T) {
		r := newRig(t)
		v := &evidence.Fake{}
		r.cfg.Verifier = &evidence.Checker{Validators: []evidence.Validator{v}}
		r.mount(r.tracker)
		r.must(r.owner.Carry(t, r.kind2Grant(1)))
		r.must(r.gw.Carry(t, r.route(route, 1, vtest.Later)))
		got := r.ask(r.question(vlook.QRecords))
		if len(got) != 2 || got[1].rec.Kind() != vrec.KindRoute || got[1].ctx.Waiting {
			t.Fatalf("the route is answered as %+v", got)
		}
		if v.Calls() != 1 {
			t.Fatalf("the validator was asked %d times, want once (the verdict is kept)", v.Calls())
		}
	})
	t.Run("no validator", func(t *testing.T) {
		r := newRig(t) // Config.Evidence names none: the checker refuses
		r.must(r.owner.Carry(t, r.kind2Grant(1)))
		r.refused("no validator", r.gw.Carry(t, r.route(route, 1, vtest.Later)), vrec.ReasonEvidence, false)
	})
	t.Run("refused by a validator", func(t *testing.T) {
		r := newRig(t)
		r.cfg.Verifier = &evidence.Checker{Validators: []evidence.Validator{&evidence.Fake{},
			&evidence.Fake{Err: &evidence.Refusal{Reason: evidence.ReasonRevoked, Err: errors.New("certificate has been revoked")}}}}
		r.mount(r.tracker)
		r.must(r.owner.Carry(t, r.kind2Grant(1)))
		r.refused("revoked", r.gw.Carry(t, r.route(route, 1, vtest.Later)), vrec.ReasonEvidence, false)
	})
	t.Run("validator down", func(t *testing.T) {
		r := newRig(t)
		r.cfg.Verifier = &evidence.Checker{Validators: []evidence.Validator{&evidence.Fake{Err: errors.New("exec: not found")}}}
		r.mount(r.tracker)
		r.must(r.owner.Carry(t, r.kind2Grant(1)))
		r.refused("down", r.gw.Carry(t, r.route(route, 1, vtest.Later)), vrec.ReasonEvidence, true)
	})
	t.Run("another key's evidence", func(t *testing.T) {
		r := newRig(t)
		v := &evidence.Fake{}
		r.cfg.Verifier = &evidence.Checker{Validators: []evidence.Validator{v}}
		r.mount(r.tracker)
		r.must(r.owner.Carry(t, r.kind2GrantFor(1, r.owner.ID))) // the binding names another key
		r.refused("another key", r.gw.Carry(t, r.route(route, 1, vtest.Later)), vrec.ReasonEvidence, false)
		if v.Calls() != 0 {
			t.Fatal("the validator was asked about evidence that does not match the grant")
		}
	})
}

// TestEvidenceConfig: the validators are named in the environment, and a
// mistake stops the start.
func TestEvidenceConfig(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"relative binary":          {"BVPC_EVIDENCE_ROUTINATOR": "routinator", "BVPC_EVIDENCE_ROUTINATOR_TALS": "/t"},
		"routinator without TALs":  {"BVPC_EVIDENCE_ROUTINATOR": "/bin/routinator"},
		"rpki-client without TALs": {"BVPC_EVIDENCE_RPKI_CLIENT": "/bin/rpki-client"},
		"options without a binary": {"BVPC_EVIDENCE_RPKI_CLIENT_TALS": "/t/lab.tal"},
		"bad timeout":              {"BVPC_EVIDENCE_TIMEOUT": "soon"},
		"zero timeout":             {"BVPC_EVIDENCE_TIMEOUT": "0s"},
		"bad TTL":                  {"BVPC_EVIDENCE_TTL": "-1m"},
		"zero TTL":                 {"BVPC_EVIDENCE_TTL": "0s"},
		"garbage TTL":              {"BVPC_EVIDENCE_TTL": "garbage"},
	} {
		if _, err := evidence.SettingsFromEnv(func(k string) string { return env[k] }, "BVPC_"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	env := map[string]string{"BVPC_EVIDENCE_ROUTINATOR": "/bin/routinator", "BVPC_EVIDENCE_ROUTINATOR_TALS": "/t",
		"BVPC_EVIDENCE_RPKI_CLIENT": "/bin/rpki-client", "BVPC_EVIDENCE_RPKI_CLIENT_TALS": "/t/a.tal, /t/b.tal", "BVPC_EVIDENCE_TIMEOUT": "5s",
		"BVPC_EVIDENCE_TTL": "1m"}
	s, err := evidence.SettingsFromEnv(func(k string) string { return env[k] }, "BVPC_")
	if err != nil {
		t.Fatal(err)
	}
	if s.Names() != "routinator,rpki-client" || s.Warning() != "" || len(s.RPKIClientTALs) != 2 || s.Timeout != 5*time.Second ||
		s.TTL != time.Minute || s.Checker().TTL != time.Minute {
		t.Fatalf("settings %+v", s)
	}
	delete(env, "BVPC_EVIDENCE_RPKI_CLIENT")
	delete(env, "BVPC_EVIDENCE_RPKI_CLIENT_TALS")
	if s, _ = evidence.SettingsFromEnv(func(k string) string { return env[k] }, "BVPC_"); s.Warning() != evidence.WarnOne {
		t.Fatalf("one validator warns %q", s.Warning())
	}
	var none evidence.Settings
	if none.Warning() != evidence.WarnNone || len(none.Checker().Validators) != 0 {
		t.Fatal("no validator gives no warning")
	}
}

// TestEvidenceKind3Refused pins kind 3 at a holder: the checker the
// settings make never accepts origin validation (kind_not_accepted), even
// with validators that accept, and a route under such a grant is refused.
func TestEvidenceKind3Refused(t *testing.T) {
	s := evidence.Settings{Routinator: "/bin/routinator", RoutinatorTALs: "/t", RPKIClient: "/bin/rpki-client", RPKIClientTALs: []string{"/t/a.tal"}}
	ck := s.Checker()
	if ck.AcceptOrigin || ck.Origin != nil {
		t.Fatal("the settings' checker takes kind 3")
	}
	g := &vrec.Grant{Member: keyOfRig(t), Prefixes: []vrec.Prefix{{Prefix: netip.MustParsePrefix("2001:db8:a::/48")}},
		Evidence: vrec.EvidenceOrigin, AS: 64500, HasAS: true}
	if r := evidence.Reason(ck.VerifyGrant(g, vtest.Now)); r != evidence.ReasonKind {
		t.Fatalf("kind 3 refused by %q, want %s", r, evidence.ReasonKind)
	}
	r := newRig(t)
	r.cfg.Verifier = &evidence.Checker{Validators: []evidence.Validator{&evidence.Fake{}}}
	r.mount(r.tracker)
	g3 := r.grant(1, vtest.Later)
	g3.Evidence, g3.AS, g3.HasAS = vrec.EvidenceOrigin, 64500, true
	r.must(r.owner.Carry(t, g3))
	r.refused("kind 3", r.gw.Carry(t, r.route("2001:db8:a:1::/64", 1, vtest.Later)), vrec.ReasonEvidence, false)
}

func keyOfRig(t *testing.T) [33]byte { return vtest.NewParty(t, 0x21, 102).ID }

// TestSpace: the network record's declared space reaches the host's
// check: a route by a grant outside it is refused (no_authority), inside
// it taken.
func TestSpace(t *testing.T) {
	route := "2001:db8:a:1::/64"
	for _, c := range []struct {
		space string
		in    bool
	}{{"2001:db8::/32", true}, {"2001:db8:b::/48", false}} {
		r := newRig(t)
		n := vtest.NetworkRecord(r.net, 1, vtest.Later)
		n.Space = []vrec.Prefix{{Prefix: netip.MustParsePrefix(c.space)}}
		r.must(r.owner.Carry(t, n))
		r.must(r.owner.Carry(t, r.grant(1, vtest.Later)))
		env := r.gw.Carry(t, r.route(route, 1, vtest.Later))
		if !c.in {
			r.refused("outside", env, vrec.ReasonAuthority, false)
			continue
		}
		r.must(env)
	}
}
