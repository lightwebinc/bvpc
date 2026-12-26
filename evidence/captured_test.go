package evidence

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestCapturedOutputs replays what Routinator 0.16.2 and rpki-client 9.7
// wrote for each case of TestLive against the lab trust anchor
// (testdata/validators, test-chain artifacts only). The reason comes from
// the exit status, rpki-client's "validation" field and this package's own
// reading of the RSC, never from the tools' words: so it is checked again
// with every line of their text replaced, and must not change.
func TestCapturedOutputs(t *testing.T) {
	dir, err := filepath.Abs(filepath.Join("testdata", "validators"))
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // test data
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	defer func(c func() time.Time) { clock = c }(clock)
	clock = func() time.Time { return time.Unix(1798257100, 0) }
	for _, c := range []struct {
		name, rsc, doc, want string
	}{
		{"routinator-good", "good.sig", "binding.cbor", ""},
		{"routinator-digest", "good.sig", "other.cbor", ReasonDigest},
		{"routinator-overclaim", "overclaim.sig", "binding.cbor", ReasonValidatorDown},
		{"routinator-expired", "expired.sig", "binding.cbor", ReasonExpired},
		{"routinator-revoked", "revoked.sig", "binding.cbor", ReasonValidatorDown},
		{"routinator-nocache", "good.sig", "binding.cbor", ReasonValidatorDown},
		{"rpki-client-good", "good.sig", "binding.cbor", ""},
		{"rpki-client-digest", "good.sig", "other.cbor", ReasonDigest},
		{"rpki-client-overclaim", "overclaim.sig", "binding.cbor", ReasonInvalid},
		{"rpki-client-expired", "expired.sig", "binding.cbor", ReasonExpired},
		{"rpki-client-revoked", "revoked.sig", "binding.cbor", ReasonInvalid},
		{"rpki-client-nocache", "good.sig", "binding.cbor", ReasonValidatorDown},
	} {
		code := strings.TrimSpace(string(read(filepath.Join(c.name, "exit"))))
		for _, reworded := range []bool{false, true} {
			out, errOut := filepath.Join(dir, c.name, "stdout"), filepath.Join(dir, c.name, "stderr")
			if reworded {
				// Every line of free text says something else; rpki-client's
				// JSON keeps its structure and only its "error" changes.
				w := t.TempDir()
				o, e := read(filepath.Join(c.name, "stdout")), read(filepath.Join(c.name, "stderr"))
				if !strings.HasPrefix(c.name, "rpki-client") || !strings.HasPrefix(string(o), "{") {
					o = []byte(reword(string(o), c.name == "routinator-good"))
				} else {
					o = []byte(strings.ReplaceAll(string(o), `"error": "`, `"error": "reworded `))
				}
				out, errOut = filepath.Join(w, "stdout"), filepath.Join(w, "stderr")
				if err := os.WriteFile(out, o, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(errOut, []byte(reword(string(e), false)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			body := "cat '" + out + "'; cat '" + errOut + "' >&2; exit " + code
			var v Validator = &Routinator{Path: stub(t, body)}
			if strings.HasPrefix(c.name, "rpki-client") {
				v = &RPKIClient{Path: stub(t, body), TALs: []string{"lab.tal"}}
			}
			err := v.Validate(context.Background(), read(c.rsc), read(c.doc))
			if Reason(err) != c.want || (c.want == "") != (err == nil) {
				t.Errorf("%s (reworded %v): %v, want %q", c.name, reworded, err, c.want)
			}
		}
	}
}

// reword replaces every line with other words, keeping Routinator's success
// line when keep is set: it is the accept, and a change to it is a refusal.
func reword(s string, keep bool) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if l == "" || (keep && strings.HasPrefix(l, "Validation of these documents succeeded")) {
			continue
		}
		lines[i] = "something else entirely " + strings.Repeat("x", i)
	}
	return strings.Join(lines, "\n")
}
