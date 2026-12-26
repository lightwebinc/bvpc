package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// stub writes a shell script that stands in for a validator.
func stub(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "validator")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil { //nolint:gosec // a test script
		t.Fatal(err)
	}
	return p
}

// TestValidatorOutputs: what each real validator's answer is read as. Only
// the exact success form is an accept. The stubs' RSC does not parse, so a
// refusal by a validator is rsc_invalid whatever its words
// (TestCapturedOutputs reads real outputs and RSCs).
func TestValidatorOutputs(t *testing.T) {
	doc := []byte("binding")
	d := sha256.Sum256(doc)
	dg := base64.StdEncoding.EncodeToString(d[:])
	ctx := context.Background()
	for name, tc := range map[string]struct {
		v    Validator
		want string
	}{
		"routinator ok": {&Routinator{Path: stub(t, `echo "Validation of these documents succeeded:"`)}, ""},
		"routinator exit 1 with the success line": {&Routinator{Path: stub(t, `echo "Validation of these documents succeeded"; exit 1`)}, ReasonValidatorDown},
		"routinator over the cap then success":    {&Routinator{Path: stub(t, `head -c 5000000 /dev/zero | tr '\0' x; echo; echo "Validation of these documents succeeded"`)}, ReasonValidatorDown},
		"rpki-client exit 1 with OK JSON": {&RPKIClient{TALs: []string{"x"}, Path: stub(t,
			`echo '{"type":"rsc","validation":"OK","filenamesandhashes":[{"hash_digest":"`+dg+`"}]}'; exit 1`)}, ReasonValidatorDown},
		"rpki-client digest twice": {&RPKIClient{TALs: []string{"x"}, Path: stub(t,
			`echo '{"type":"rsc","validation":"OK","filenamesandhashes":[{"hash_digest":"`+dg+`"},{"hash_digest":"`+dg+`"}]}'`)}, ReasonDigest},
		"rpki-client over the cap": {&RPKIClient{TALs: []string{"x"}, Path: stub(t,
			`printf '{"type":"rsc","validation":"OK","filenamesandhashes":[{"hash_digest":"`+dg+`"}]}'; head -c 5000000 /dev/zero | tr '\0' ' '`)}, ReasonValidatorDown},
		"routinator exit 0 only": {&Routinator{Path: stub(t, `exit 0`)}, ReasonValidatorDown},
		"routinator revoked": {&Routinator{Path: stub(t, `echo "[ERROR] Valdation failed: certificate has been revoked" >&2
echo "[ERROR] RSC did not validate." >&2; exit 1`)}, ReasonValidatorDown},
		"routinator no match":   {&Routinator{Path: stub(t, `echo "Failed to match document to valid entry in the check list" >&2; exit 1`)}, ReasonValidatorDown},
		"routinator other fail": {&Routinator{Path: stub(t, `echo "Fatal: no cache" >&2; exit 1`)}, ReasonValidatorDown},
		"routinator missing":    {&Routinator{Path: "/nonexistent/routinator"}, ReasonValidatorDown},
		"routinator no path":    {&Routinator{}, ReasonValidatorDown},
		"routinator chatty":     {&Routinator{Path: stub(t, `head -c 5000000 /dev/zero; echo "Validation of these documents succeeded"`)}, ReasonValidatorDown},
		"rpki-client ok": {&RPKIClient{TALs: []string{"x"}, Path: stub(t,
			`echo '{"type":"rsc","validation":"OK","filenamesandhashes":[{"hash_digest":"`+dg+`"}]}'`)}, ""},
		"rpki-client named only": {&RPKIClient{TALs: []string{"x"}, Path: stub(t,
			`echo '{"type":"rsc","validation":"OK","filenamesandhashes":[{"filename":"b","hash_digest":"`+dg+`"}]}'`)}, ReasonDigest},
		"rpki-client failed, exit 0": {&RPKIClient{TALs: []string{"x"}, Path: stub(t,
			`echo '{"type":"rsc","validation":"Failed","error":"certificate revoked","filenamesandhashes":[{"hash_digest":"`+dg+`"}]}'`)}, ReasonInvalid},
		"rpki-client other failure": {&RPKIClient{TALs: []string{"x"}, Path: stub(t,
			`echo '{"type":"rsc","validation":"Failed, resource not subset"}'`)}, ReasonInvalid},
		"rpki-client no validation": {&RPKIClient{TALs: []string{"x"}, Path: stub(t, `echo '{"type":"rsc"}'`)}, ReasonInvalid},
		"rpki-client not json":      {&RPKIClient{TALs: []string{"x"}, Path: stub(t, `echo 'no manifest'`)}, ReasonValidatorDown},
		"rpki-client two objects":   {&RPKIClient{TALs: []string{"x"}, Path: stub(t, `echo '{"type":"rsc","validation":"OK"}{}'`)}, ReasonValidatorDown},
		"rpki-client other type":    {&RPKIClient{TALs: []string{"x"}, Path: stub(t, `echo '{"type":"roa","validation":"OK"}'`)}, ReasonValidatorDown},
		"rpki-client exit 1":        {&RPKIClient{TALs: []string{"x"}, Path: stub(t, `exit 1`)}, ReasonValidatorDown},
		"rpki-client no TAL":        {&RPKIClient{Path: stub(t, `exit 0`)}, ReasonValidatorDown},
		"rpki-client slow":          {&RPKIClient{TALs: []string{"x"}, Path: stub(t, `sleep 5`)}, ReasonValidatorDown},
	} {
		c, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		err := tc.v.Validate(c, []byte("rsc"), doc)
		cancel()
		if Reason(err) != tc.want || (tc.want == "") != (err == nil) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

func TestRoutinatorArgs(t *testing.T) {
	r := &Routinator{TALDir: "T", RepositoryDir: "C", Args: []string{"--disable-rrdp"}}
	got := r.args("R", "D")
	want := []string{"--no-rir-tals", "--extra-tals-dir", "T", "--repository-dir", "C", "--disable-rrdp", "rsc", "-n", "--document", "D", "R"}
	if len(got) != len(want) {
		t.Fatalf("%q", got)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("%q", got)
		}
	}
}
