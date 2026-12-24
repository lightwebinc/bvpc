package evidence

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// VRP is one validated ROA payload: an AS number may originate a prefix and
// any more specific one up to MaxLength.
type VRP struct {
	AS        uint32
	Prefix    netip.Prefix
	MaxLength int
}

// VRPSource gives the validated ROA payloads of a local validator.
type VRPSource interface {
	VRPs(ctx context.Context) ([]VRP, error)
}

// StaticVRPs is a fixed set of payloads, for tests.
type StaticVRPs []VRP

// VRPs gives the set.
func (s StaticVRPs) VRPs(context.Context) ([]VRP, error) { return s, nil }

// checkOrigin is kind 3: the claim gives an AS number, and every prefix,
// with every more specific one up to its maximum length, is Valid for it
// (RFC 6811): one payload of the same AS number covers the prefix and its
// MaxLength is at least the prefix's maximum length.
func (c *Checker) checkOrigin(ctx context.Context, cl Claim, now time.Time) error {
	if !cl.HasAS || cl.AS == 0 {
		return refuse(ReasonAS, "a grant by evidence kind 3 gives no AS number")
	}
	vrps, err := c.payloads(ctx, now)
	if err != nil {
		return err
	}
	for _, p := range cl.Prefixes {
		ml := max(p.MaxLen, p.Bits())
		ok := false
		for _, v := range vrps {
			if v.AS == cl.AS && v.Prefix.Addr().BitLen() == p.Addr().BitLen() && v.Prefix.Bits() <= p.Bits() &&
				v.Prefix.Contains(p.Addr()) && v.MaxLength >= ml {
				ok = true
				break
			}
		}
		if !ok {
			return refuse(ReasonOriginInvalid, "%v up to /%d is not Valid for AS %d", p.Prefix, ml, cl.AS)
		}
	}
	return nil
}

// payloads gives the kept payloads, or asks the source when they are older
// than TTL.
func (c *Checker) payloads(ctx context.Context, now time.Time) ([]VRP, error) {
	if c.Origin == nil {
		return nil, refuse(ReasonOriginNoSource, "no source of validated ROA payloads is configured")
	}
	c.mu.Lock()
	if c.vrpsSet && !now.Before(c.vrpsAt) && now.Before(c.vrpsAt.Add(orDur(c.TTL, DefaultTTL))) {
		v := c.vrps
		c.mu.Unlock()
		return v, nil
	}
	c.mu.Unlock()
	vctx, cancel := context.WithTimeout(ctx, orDur(c.Timeout, DefaultTimeout))
	defer cancel()
	v, err := c.Origin.VRPs(vctx)
	if err == nil && vctx.Err() != nil {
		err = vctx.Err()
	}
	if err != nil {
		return nil, refuse(ReasonValidatorDown, "the ROA payloads: %w", err)
	}
	c.mu.Lock()
	c.vrps, c.vrpsAt, c.vrpsSet = v, now, true
	c.mu.Unlock()
	return v, nil
}

// VRPs runs `routinator vrps -n --complete -f json` with the Routinator's
// configuration and reads its route origins.
func (r *Routinator) VRPs(ctx context.Context) ([]VRP, error) {
	a := []string{}
	if !r.RIRTALs {
		a = append(a, "--no-rir-tals")
	}
	if r.TALDir != "" {
		a = append(a, "--extra-tals-dir", r.TALDir)
	}
	if r.RepositoryDir != "" {
		a = append(a, "--repository-dir", r.RepositoryDir)
	}
	a = append(a, r.Args...)
	a = append(a, "vrps", "--complete", "-f", "json", "--no-router-keys", "--no-aspas")
	if !r.Update {
		a = append(a, "-n")
	}
	out, errOut, err := run(ctx, r.Path, a)
	if err != nil {
		return nil, fmt.Errorf("routinator vrps: %w: %s", err, lastLines(errOut))
	}
	return parseRoutinatorVRPs(out)
}

func parseRoutinatorVRPs(out []byte) ([]VRP, error) {
	var doc struct {
		ROAs []struct {
			ASN       json.RawMessage `json:"asn"`
			Prefix    string          `json:"prefix"`
			MaxLength int             `json:"maxLength"`
		} `json:"roas"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("routinator vrps: %w", err)
	}
	vs := make([]VRP, 0, len(doc.ROAs))
	for _, r := range doc.ROAs {
		s := strings.TrimPrefix(strings.Trim(string(r.ASN), `"`), "AS")
		as, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("routinator vrps: AS %s", r.ASN)
		}
		p, err := netip.ParsePrefix(r.Prefix)
		if err != nil || p.Masked() != p || r.MaxLength < p.Bits() || r.MaxLength > p.Addr().BitLen() {
			return nil, fmt.Errorf("routinator vrps: payload %s max %d", r.Prefix, r.MaxLength)
		}
		vs = append(vs, VRP{AS: uint32(as), Prefix: p, MaxLength: r.MaxLength})
	}
	return vs, nil
}
