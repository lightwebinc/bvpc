package vcli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/carrier"

	"github.com/lightwebinc/bvpc/vrec"
)

// originator is the BRC-100 originator of every wallet call, the one
// bgateway's tools use on the same home.
const originator = "bgateway"

// profile is the wallet profile of a home. It is bgateway's, value for
// value (bgateway internal/realtree), so that a gateway's home opens here
// with the same identity and the same coin. bgateway exports none of it.
var profile = bwallet.Profile{
	FundProtocol:   wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: vrec.ProtocolName},
	FundKeyID:      "fund",
	FundBasket:     "bgateway fund",
	Version:        "bgateway-lab-1",
	LegacyPoolFile: "bgateway-pool.json",
}

// Files of a home. identity.json and wallet.json are bwallet's, and "lock"
// is the lock bgateway's tools hold while they run on the home.
const (
	identityFile = "identity.json"
	gatewayLock  = "lock"
	stateFile    = "bvpc.json"
	stateLock    = "bvpc.lock"
	stateVersion = 1
)

var errHome = errors.New("home directory")

// sheetRec is one sheet of record stamps the home holds.
type sheetRec struct {
	Txid string `json:"txid"`
	// Tx is the raw sheet, hex; BUMP its Merkle path, hex, once mined.
	Tx     string `json:"tx"`
	BUMP   string `json:"bump,omitempty"`
	Height uint32 `json:"height,omitempty"`
	// Pending is a sheet sent for mining whose proof is not held yet, and
	// FeeInput the coin it spends.
	Pending  bool            `json:"pending,omitempty"`
	FeeInput *bwallet.Output `json:"fee_input,omitempty"`
	// Outputs is how many stamps the sheet holds and Satoshis each one's
	// value. Stamps below Next are used.
	Outputs  int    `json:"outputs"`
	Satoshis uint64 `json:"satoshis"`
	Next     int    `json:"next"`
}

type state struct {
	Version int        `json:"version"`
	Sheets  []sheetRec `json:"sheets"`
	// Sequences holds the last sequence this home signed under each name.
	Sequences map[string]uint64 `json:"sequences"`
}

// home is an open home: the signer's identity, its sheets of record stamps
// and the last sequence it signed under each name.
type home struct {
	dir     string
	w       *bwallet.Embedded
	id      [33]byte
	st      state
	unlocks []func()
}

func flock(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // inside the home
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // a file descriptor
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("in use by another process")
		}
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:gosec // a file descriptor
		_ = f.Close()
	}, nil
}

// absHome is the home's absolute path. A home keeps a private key, so one
// inside a repository is refused.
func absHome(dir string) (string, error) {
	if dir == "" {
		return "", fmt.Errorf("%w: -home is required", errHome)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	for d := abs; ; {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return "", fmt.Errorf("%w: %s is inside the repository at %s; a home keeps a private key", errHome, abs, d)
		}
		parent := filepath.Dir(d)
		if parent == d {
			return abs, nil
		}
		d = parent
	}
}

// initHome creates a home with a new identity and no coin. The directory
// must not exist, or be empty and private.
func initHome(dir string) (*home, error) {
	abs, err := absHome(dir)
	if err != nil {
		return nil, err
	}
	switch fi, err := os.Stat(abs); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	case !fi.IsDir() || fi.Mode().Perm()&0o077 != 0:
		return nil, fmt.Errorf("%w: %s is not a directory of mode 0700", errHome, abs)
	default:
		if entries, err := os.ReadDir(abs); err != nil || len(entries) > 0 {
			return nil, fmt.Errorf("%w: %s exists and is not empty", errHome, abs)
		}
	}
	if _, err := bwallet.Create(abs, profile); err != nil {
		return nil, err
	}
	return openHome(abs, false)
}

// openHome opens a home and takes this command's lock on it. With coin set
// it also opens the home's coin and takes the lock bgateway's tools hold,
// so no coin is spent while a gateway runs on the home. Without it only
// the identity is read: a record is signed, and a stamp of a sheet this
// command keeps is used, beside a running gateway.
func openHome(dir string, coin bool) (*home, error) {
	abs, err := absHome(dir)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("%w: %w (bvpc home init creates one)", errHome, err)
	}
	if !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: %s must be a directory of mode 0700: it holds a private key", errHome, abs)
	}
	h := &home{dir: abs}
	locks := []string{stateLock}
	if coin {
		locks = append(locks, gatewayLock)
	}
	for _, name := range locks {
		unlock, err := flock(filepath.Join(abs, name))
		if err != nil {
			h.Close()
			return nil, fmt.Errorf("%w: %s: %w", errHome, abs, err)
		}
		h.unlocks = append(h.unlocks, unlock)
	}
	if coin {
		h.w, err = bwallet.Open(abs, profile)
	} else {
		h.w, err = bwallet.OpenIdentity(filepath.Join(abs, identityFile), nil, profile)
	}
	if err != nil {
		h.Close()
		return nil, err
	}
	h.w.Originator = originator
	copy(h.id[:], h.w.IdentityKey().Compressed())
	if err := h.load(); err != nil {
		h.Close()
		return nil, err
	}
	return h, nil
}

// Close releases the home's locks.
func (h *home) Close() {
	for i := len(h.unlocks) - 1; i >= 0; i-- {
		h.unlocks[i]()
	}
	h.unlocks = nil
}

func (h *home) load() error {
	h.st = state{Version: stateVersion, Sequences: map[string]uint64{}}
	raw, err := os.ReadFile(filepath.Join(h.dir, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &h.st); err != nil {
		return fmt.Errorf("%s: %w", stateFile, err)
	}
	if h.st.Version != stateVersion {
		return fmt.Errorf("%s: version %d, want %d", stateFile, h.st.Version, stateVersion)
	}
	if h.st.Sequences == nil {
		h.st.Sequences = map[string]uint64{}
	}
	return nil
}

func (h *home) save() error {
	raw, err := json.MarshalIndent(&h.st, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(h.dir, stateFile), append(raw, '\n'), 0o600)
}

// writeAtomic writes a file so that a reader, or a crash, sees the old
// file or the new one.
func writeAtomic(path string, data []byte, perm os.FileMode) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(perm); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path)) //nolint:gosec // the file's own directory
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// transaction parses a sheet with its Merkle path.
func (r *sheetRec) transaction() (*transaction.Transaction, error) {
	tx, err := transaction.NewTransactionFromHex(r.Tx)
	if err != nil {
		return nil, fmt.Errorf("sheet %s: %w", r.Txid, err)
	}
	if got := tx.TxID().String(); got != r.Txid {
		return nil, fmt.Errorf("sheet %s: its transaction hashes to %s", r.Txid, got)
	}
	if r.BUMP != "" {
		if tx.MerklePath, err = transaction.NewMerklePathFromHex(r.BUMP); err != nil {
			return nil, fmt.Errorf("sheet %s: its proof: %w", r.Txid, err)
		}
	}
	return tx, nil
}

func (r *sheetRec) usable() bool { return !r.Pending && r.BUMP != "" && r.Next < r.Outputs }

// stampsLeft is how many record stamps the home has not used.
func (h *home) stampsLeft() int {
	n := 0
	for i := range h.st.Sheets {
		if r := &h.st.Sheets[i]; r.usable() {
			n += r.Outputs - r.Next
		}
	}
	return n
}

// errNoStamp is a home with no record stamp left.
var errNoStamp = errors.New("no record stamp left (bvpc sheet mint mints a sheet)")

// takeStamp hands out the next unused stamp, oldest sheet first. The stamp
// is written down as used before it is returned, so no stamp carries two
// records; a failure after this wastes one.
func (h *home) takeStamp() (*transaction.Transaction, uint32, error) {
	for i := range h.st.Sheets {
		r := &h.st.Sheets[i]
		if !r.usable() {
			continue
		}
		tx, err := r.transaction()
		if err != nil {
			return nil, 0, err
		}
		vout := r.Next
		r.Next++
		if err := h.save(); err != nil {
			r.Next--
			return nil, 0, err
		}
		return tx, uint32(vout), nil //nolint:gosec // below the sheet's output count
	}
	return nil, 0, fmt.Errorf("%w in %s", errNoStamp, h.dir)
}

// stampLock is the script each stamp of a record sheet is locked with: the
// home's key under the record stamp's derivation, with its tag.
func (h *home) stampLock(ctx context.Context) (*script.Script, error) {
	return carrier.FundingLock(ctx, h.w, originator, vrec.Params())
}

// seqKey names a record in the home's sequences.
func seqKey(n vrec.Name) string {
	return fmt.Sprintf("%x/%d/%x/%d/%x", n.Network[:], n.Kind, n.Subject[:], n.Authority, n.Peer[:])
}

// tableKey names a network's static file in the home's sequences.
func tableKey(network [32]byte) string { return hex.EncodeToString(network[:]) + "/table" }

// keepSequence writes down the sequence signed under a key, never lowering
// it.
func (h *home) keepSequence(key string, seq uint64) error {
	if seq <= h.st.Sequences[key] {
		return nil
	}
	h.st.Sequences[key] = seq
	return h.save()
}
