package evidence

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// Settings name the validators a holder of records asks: an overlay host
// (vmod, from the environment) and a gateway (bgateway, from its
// configuration file). Settings that name no validator give a Checker that
// refuses every grant by kind 2 or 3 (ReasonNoValidator): a holder fails
// closed, never open.
type Settings struct {
	// Routinator is the routinator binary; empty: Routinator is not asked.
	Routinator string `json:"routinator"`
	// RoutinatorTALs is the directory of TALs it validates against;
	// required with Routinator. Its bundled RIR TALs are left out.
	RoutinatorTALs string `json:"routinator_tals"`
	// RoutinatorCache is its repository cache, kept current by something
	// else (a Routinator update on a timer).
	RoutinatorCache string `json:"routinator_cache"`
	// RoutinatorArgs are more global options, before the command.
	RoutinatorArgs []string `json:"routinator_args"`
	// RPKIClient is the rpki-client binary; empty: rpki-client is not asked.
	RPKIClient string `json:"rpki_client"`
	// RPKIClientTALs are the TAL files it validates against; at least one
	// with RPKIClient.
	RPKIClientTALs []string `json:"rpki_client_tals"`
	// RPKIClientCache is its cache, filled by a sync with the same TALs.
	RPKIClientCache string `json:"rpki_client_cache"`
	// RPKIClientArgs are more options, before -f.
	RPKIClientArgs []string `json:"rpki_client_args"`
	// WorkDir holds the files of one check ("" is the system's).
	WorkDir string `json:"work_dir"`
	// Timeout bounds one validator's answer (DefaultTimeout when zero).
	Timeout time.Duration `json:"-"`
	// TTL bounds how long an accepted verdict is kept (DefaultTTL when
	// zero, 5 minutes), and how long kind 3's validated ROA payloads are kept. A
	// lower value sees a revocation sooner and asks the validators more often.
	TTL time.Duration `json:"-"`
}

// The environment variables SettingsFromEnv reads, after a prefix.
const (
	EnvRoutinator      = "EVIDENCE_ROUTINATOR"
	EnvRoutinatorTALs  = "EVIDENCE_ROUTINATOR_TALS"
	EnvRoutinatorCache = "EVIDENCE_ROUTINATOR_CACHE"
	EnvRoutinatorArgs  = "EVIDENCE_ROUTINATOR_ARGS"
	EnvRPKIClient      = "EVIDENCE_RPKI_CLIENT"
	EnvRPKIClientTALs  = "EVIDENCE_RPKI_CLIENT_TALS"
	EnvRPKIClientCache = "EVIDENCE_RPKI_CLIENT_CACHE"
	EnvRPKIClientArgs  = "EVIDENCE_RPKI_CLIENT_ARGS"
	EnvWorkDir         = "EVIDENCE_WORK_DIR"
	EnvTimeout         = "EVIDENCE_TIMEOUT"
	EnvTTL             = "EVIDENCE_TTL"
)

// WarnOne is the warning for settings that name one validator.
const WarnOne = "one validator configured; a production checker asks both Routinator and rpki-client, and every one must accept"

// WarnNone is the warning for settings that name no validator.
const WarnNone = "no validator configured; every grant by evidence kind 2 or 3 is refused (no_validator)"

// SettingsFromEnv reads settings from the environment: prefix followed by
// each Env name. Lists (the TALs of rpki-client, the extra arguments) are
// comma-separated. Every mistake is an error.
func SettingsFromEnv(getenv func(string) string, prefix string) (Settings, error) {
	get := func(name string) string { return strings.TrimSpace(getenv(prefix + name)) }
	list := func(name string) []string {
		var out []string
		for _, v := range strings.Split(get(name), ",") {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, v)
			}
		}
		return out
	}
	s := Settings{
		Routinator: get(EnvRoutinator), RoutinatorTALs: get(EnvRoutinatorTALs), RoutinatorCache: get(EnvRoutinatorCache),
		RoutinatorArgs: list(EnvRoutinatorArgs),
		RPKIClient:     get(EnvRPKIClient), RPKIClientTALs: list(EnvRPKIClientTALs), RPKIClientCache: get(EnvRPKIClientCache),
		RPKIClientArgs: list(EnvRPKIClientArgs),
		WorkDir:        get(EnvWorkDir),
	}
	for _, d := range []struct {
		name string
		to   *time.Duration
	}{{EnvTimeout, &s.Timeout}, {EnvTTL, &s.TTL}} {
		t := get(d.name)
		if t == "" {
			continue
		}
		v, err := time.ParseDuration(t)
		if err != nil || v <= 0 {
			return Settings{}, fmt.Errorf("%s%s: %q is not a positive duration", prefix, d.name, t)
		}
		*d.to = v
	}
	if err := s.Check(); err != nil {
		return Settings{}, fmt.Errorf("%sEVIDENCE_*: %w", prefix, err)
	}
	return s, nil
}

// Check reports settings that cannot run: a path that is not absolute, a
// validator without its trust anchors, or options for a validator that is
// not named.
func (s *Settings) Check() error {
	abs := func(what, p string) error {
		if p != "" && !filepath.IsAbs(p) {
			return fmt.Errorf("%s %q is not an absolute path", what, p)
		}
		return nil
	}
	errs := []error{
		abs("the routinator binary", s.Routinator), abs("Routinator's TAL directory", s.RoutinatorTALs),
		abs("Routinator's cache", s.RoutinatorCache), abs("the rpki-client binary", s.RPKIClient),
		abs("rpki-client's cache", s.RPKIClientCache), abs("the work directory", s.WorkDir),
	}
	for _, t := range s.RPKIClientTALs {
		errs = append(errs, abs("an rpki-client TAL", t))
	}
	if s.Routinator != "" && s.RoutinatorTALs == "" {
		errs = append(errs, errors.New("routinator is named without its TAL directory"))
	}
	if s.Routinator == "" && (s.RoutinatorTALs != "" || s.RoutinatorCache != "" || len(s.RoutinatorArgs) > 0) {
		errs = append(errs, errors.New("options for Routinator are given and Routinator is not named"))
	}
	if s.RPKIClient != "" && len(s.RPKIClientTALs) == 0 {
		errs = append(errs, errors.New("rpki-client is named without a TAL"))
	}
	if s.RPKIClient == "" && (len(s.RPKIClientTALs) > 0 || s.RPKIClientCache != "" || len(s.RPKIClientArgs) > 0) {
		errs = append(errs, errors.New("rpki-client's options are given and rpki-client is not named"))
	}
	if s.Timeout < 0 {
		errs = append(errs, errors.New("a negative timeout"))
	}
	if s.TTL < 0 {
		errs = append(errs, errors.New("a negative verdict TTL"))
	}
	return errors.Join(errs...)
}

// Validators are the validators the settings name, Routinator first.
func (s *Settings) Validators() []Validator {
	var out []Validator
	if s.Routinator != "" {
		out = append(out, &Routinator{Path: s.Routinator, TALDir: s.RoutinatorTALs, RepositoryDir: s.RoutinatorCache,
			Args: s.RoutinatorArgs, WorkDir: s.WorkDir})
	}
	if s.RPKIClient != "" {
		out = append(out, &RPKIClient{Path: s.RPKIClient, TALs: s.RPKIClientTALs, CacheDir: s.RPKIClientCache,
			Args: s.RPKIClientArgs, WorkDir: s.WorkDir})
	}
	return out
}

// Checker is a checker that asks the validators the settings name. It
// never accepts kind 3 (no network's policy is read here), and with no
// validator it refuses every grant by kind 2.
func (s *Settings) Checker() *Checker {
	return &Checker{Validators: s.Validators(), Timeout: s.Timeout, TTL: s.TTL}
}

// Warning is what an operator should read about the settings, or "": no
// validator (every grant by kind 2 or 3 refused) or one (two independent
// validators must agree in production).
func (s *Settings) Warning() string {
	switch len(s.Validators()) {
	case 0:
		return WarnNone
	case 1:
		return WarnOne
	}
	return ""
}

// Names are the validators' names, for a log line.
func (s *Settings) Names() string {
	var out []string
	for _, v := range s.Validators() {
		out = append(out, v.Name())
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ",")
}
