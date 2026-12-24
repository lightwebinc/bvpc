package vcli

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/lightwebinc/bvpc/vrec"
)

// assertion is one locally added prefix assertion of RFC 8416, section
// 3.4.1: "prefix" and "asn" are required, the other two optional.
type assertion struct {
	ASN             uint32 `json:"asn"`
	Prefix          string `json:"prefix"`
	MaxPrefixLength int    `json:"maxPrefixLength"`
	Comment         string `json:"comment"`
}

// slurm is an RFC 8416 file. The RFC wants exactly these members, the two
// filter lists and the two assertion lists included when empty.
type slurm struct {
	SlurmVersion            int `json:"slurmVersion"`
	ValidationOutputFilters struct {
		PrefixFilters []struct{} `json:"prefixFilters"`
		BgpsecFilters []struct{} `json:"bgpsecFilters"`
	} `json:"validationOutputFilters"`
	LocallyAddedAssertions struct {
		PrefixAssertions []assertion `json:"prefixAssertions"`
		BgpsecAssertions []struct{}  `json:"bgpsecAssertions"`
	} `json:"locallyAddedAssertions"`
}

// assertions writes the RFC 8416 file of a network's grants in force: one
// assertion for each prefix of each grant that carries an AS number. An
// assertion must carry an AS number, so a grant without one is left out,
// and named in skipped.
func assertions(network [32]byte, grants []*vrec.Grant) (file []byte, skipped []string, err error) {
	var s slurm
	s.SlurmVersion = 1
	s.ValidationOutputFilters.PrefixFilters = []struct{}{}
	s.ValidationOutputFilters.BgpsecFilters = []struct{}{}
	s.LocallyAddedAssertions.PrefixAssertions = []assertion{}
	s.LocallyAddedAssertions.BgpsecAssertions = []struct{}{}
	for _, g := range grants {
		if !g.HasAS {
			skipped = append(skipped, fmt.Sprintf("grant to %x (sequence %d) has no AS number", g.Member, g.Sequence))
			continue
		}
		if g.Evidence != vrec.EvidenceGrant {
			// Its AS number is the registry's; the RPKI already says what it
			// may originate. A local assertion would let the grant speak for it.
			skipped = append(skipped, fmt.Sprintf("grant to %x (sequence %d) is by evidence kind %d: not asserted locally", g.Member, g.Sequence, g.Evidence))
			continue
		}
		for _, p := range g.Prefixes {
			s.LocallyAddedAssertions.PrefixAssertions = append(s.LocallyAddedAssertions.PrefixAssertions, assertion{
				ASN: g.AS, Prefix: p.String(), MaxPrefixLength: p.MaxLen,
				Comment: fmt.Sprintf("bvpc network %x, grant to %x, sequence %d", network[:8], g.Member[:8], g.Sequence),
			})
		}
	}
	as := s.LocallyAddedAssertions.PrefixAssertions
	sort.Slice(as, func(i, j int) bool {
		if as[i].Prefix != as[j].Prefix {
			return as[i].Prefix < as[j].Prefix
		}
		return as[i].ASN < as[j].ASN
	})
	sort.Strings(skipped)
	file, err = json.MarshalIndent(&s, "", "  ")
	return append(file, '\n'), skipped, err
}

// staticTable is the table of a static file from a network's records in
// force. A static file's reader takes a route only by an owner's grant to
// a member with the role gateway, so a route by peering and a route of a
// border gateway are left out, and named in left.
func staticTable(network [32]byte, grants []*vrec.Grant, routes []*vrec.Route, seq, issued, exp uint64) (*vrec.Table, []string) {
	t := &vrec.Table{Network: network, Sequence: seq, Issued: issued, Expiry: exp, Grants: grants}
	role := map[[33]byte]uint8{}
	for _, g := range grants {
		role[g.Member] = g.Role
	}
	var left []string
	for _, r := range routes {
		switch {
		case len(r.Authority) != 1 || r.Authority[0].Kind != vrec.EvidenceGrant:
			left = append(left, fmt.Sprintf("route of %x (sequence %d) is by peering", r.Gateway, r.Sequence))
		case role[r.Gateway] != vrec.RoleGateway:
			left = append(left, fmt.Sprintf("route of %x (sequence %d): its gateway's grant has the role border", r.Gateway, r.Sequence))
		default:
			t.Routes = append(t.Routes, r)
		}
	}
	sort.Strings(left)
	return t, left
}
