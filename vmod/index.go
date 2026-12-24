package vmod

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"

	"github.com/lightwebinc/bvpc/vrec"
)

// JournalFile is the journal's file in the state directory.
const JournalFile = "bvpc-v1.jsonl"

// Line is one journal line. The first line of a journal names the host
// identifier marks are counted under. Every other line is one change: a
// record taken (its envelope and its carrier), or a carrier dropped.
type Line struct {
	// Host is set on the first line only.
	Host string `json:"host,omitempty"`
	// Mark is the change's mark.
	Mark uint64 `json:"m,omitempty"`
	// Carrier is the carrier's txid.
	Carrier string `json:"c,omitempty"`
	// Envelope is the record's signed envelope.
	Envelope []byte `json:"e,omitempty"`
	// Withdrawn says the record had expired when it was taken: it holds
	// its name's sequence and is not in force.
	Withdrawn bool `json:"w,omitempty"`
	// Drop says the carrier left the host's storage: its record keeps its
	// name's sequence and is answered no more.
	Drop bool `json:"d,omitempty"`
}

// Journal is where the lines live. Append is durable when it returns.
type Journal interface {
	// Load returns the host identifier and every line after the first.
	Load() (host string, lines []Line, err error)
	Append(l Line) error
}

func newHostID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// MemoryJournal is a journal in memory, for tests.
type MemoryJournal struct {
	mu    sync.Mutex
	host  string
	Lines []Line
}

// Load implements Journal.
func (m *MemoryJournal) Load() (string, []Line, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.host == "" {
		id, err := newHostID()
		if err != nil {
			return "", nil, err
		}
		m.host = id
	}
	return m.host, append([]Line(nil), m.Lines...), nil
}

// Append implements Journal.
func (m *MemoryJournal) Append(l Line) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Lines = append(m.Lines, l)
	return nil
}

// FileJournal is the journal as a file that is only ever appended to. Each
// line is written and synced before Append returns. A last line cut short
// by a crash is cut off on load; any other line that does not parse stops
// the load, because a line skipped could lower a name's sequence.
type FileJournal struct {
	Path string
	mu   sync.Mutex
	f    *os.File
}

// NewFileJournal makes the directory and names the file.
func NewFileJournal(dir string) (*FileJournal, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &FileJournal{Path: filepath.Join(dir, JournalFile)}, nil
}

func (j *FileJournal) open() error {
	if j.f != nil {
		return nil
	}
	f, err := os.OpenFile(j.Path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	j.f = f
	return nil
}

func (j *FileJournal) write(l Line) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	if _, err := j.f.Write(append(b, '\n')); err != nil {
		return err
	}
	return j.f.Sync()
}

// Load implements Journal.
func (j *FileJournal) Load() (string, []Line, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.open(); err != nil {
		return "", nil, err
	}
	text, err := os.ReadFile(j.Path)
	if err != nil {
		return "", nil, err
	}
	if end := bytes.LastIndexByte(text, '\n') + 1; end < len(text) {
		// A line cut short by a crash: nothing acted on it.
		if err := j.f.Truncate(int64(end)); err != nil {
			return "", nil, err
		}
		text = text[:end]
	}
	var lines []Line
	sc := bufio.NewScanner(bytes.NewReader(text))
	sc.Buffer(make([]byte, 0, 1<<16), 4*vrec.MaxEnvelope)
	for n := 1; sc.Scan(); n++ {
		var l Line
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			return "", nil, fmt.Errorf("%s line %d: %w", j.Path, n, err)
		}
		lines = append(lines, l)
	}
	if err := sc.Err(); err != nil {
		return "", nil, fmt.Errorf("%s: %w", j.Path, err)
	}
	if len(lines) == 0 {
		id, err := newHostID()
		if err != nil {
			return "", nil, err
		}
		if err := j.write(Line{Host: id}); err != nil {
			return "", nil, err
		}
		return id, nil, nil
	}
	if lines[0].Host == "" {
		return "", nil, fmt.Errorf("%s: the first line names no host identifier", j.Path)
	}
	return lines[0].Host, lines[1:], nil
}

// Append implements Journal.
func (j *FileJournal) Append(l Line) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.open(); err != nil {
		return err
	}
	return j.write(l)
}

// Close closes the file.
func (j *FileJournal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.f == nil {
		return nil
	}
	err := j.f.Close()
	j.f = nil
	return err
}

// entry is what the index keeps for one name: the record with the highest
// sequence it took.
type entry struct {
	name    vrec.Name
	held    vrec.Held
	record  vrec.Record
	carrier chainhash.Hash
	mark    uint64
	// withdrawn: the record had expired when taken. dropped: its carrier
	// left storage. Either way the sequence stays and the record is not in
	// force.
	withdrawn bool
	dropped   bool
}

// Index holds one record a name, for every network a host carries. It
// keeps the rules of replacement: the highest sequence wins, a lower one
// and a different record under the same one are refused, and a name whose
// record was withdrawn keeps its sequence. It is safe for concurrent use.
type Index struct {
	mu      sync.RWMutex
	journal Journal
	host    string
	mark    uint64
	names   map[vrec.Name]*entry
	carrier map[chainhash.Hash]vrec.Name
	// known are the carriers of every line, replaced ones included.
	known map[chainhash.Hash]bool
}

// NewIndex makes an empty index over a journal. Load fills it.
func NewIndex(j Journal) *Index {
	return &Index{journal: j, names: map[vrec.Name]*entry{}, carrier: map[chainhash.Hash]vrec.Name{}, known: map[chainhash.Hash]bool{}}
}

// Load reads the journal into the index and returns how many lines it
// held.
func (x *Index) Load() (int, error) {
	host, lines, err := x.journal.Load()
	if err != nil {
		return 0, err
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.host = host
	for i, l := range lines {
		if err := x.apply(l); err != nil {
			return 0, fmt.Errorf("vmod: journal change %d: %w", i+1, err)
		}
	}
	return len(lines), nil
}

// Host is the identifier marks are counted under.
func (x *Index) Host() string {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.host
}

func (x *Index) apply(l Line) error {
	id, err := chainhash.NewHashFromHex(l.Carrier)
	if err != nil {
		return err
	}
	if l.Mark <= x.mark {
		return fmt.Errorf("mark %d after %d", l.Mark, x.mark)
	}
	x.mark = l.Mark
	if l.Drop {
		if n, ok := x.carrier[*id]; ok {
			x.names[n].dropped = true
			x.names[n].mark = l.Mark
		}
		return nil
	}
	e, err := vrec.Parse(l.Envelope)
	if err != nil {
		return err
	}
	r, err := e.Record()
	if err != nil {
		return err
	}
	name, err := vrec.NameOf(r)
	if err != nil {
		return err
	}
	if old := x.names[name]; old != nil {
		delete(x.carrier, old.carrier)
	}
	x.names[name] = &entry{name: name, held: vrec.Held{Sequence: vrec.SequenceOf(r), Hash: vrec.Hash(e.Body)}, record: r,
		carrier: *id, mark: l.Mark, withdrawn: l.Withdrawn}
	x.carrier[*id] = name
	x.known[*id] = true
	return nil
}

// Held is what the index keeps for a name, or nil.
func (x *Index) Held(n vrec.Name) *vrec.Held {
	x.mu.RLock()
	defer x.mu.RUnlock()
	if e := x.names[n]; e != nil {
		h := e.held
		return &h
	}
	return nil
}

// Known reports whether a carrier was ever taken.
func (x *Index) Known(carrier chainhash.Hash) bool {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.known[carrier]
}

// Take puts a record's envelope under its name by the rules of
// replacement, at the clock now. It returns the decision and, when a held
// record was replaced, that record's carrier. A lower sequence is
// vrec.ErrSequence and a different record under the held sequence is
// vrec.ErrDifferent. The change is in the journal before Take returns.
func (x *Index) Take(env []byte, carrier chainhash.Hash, now time.Time) (vrec.Decision, *chainhash.Hash, error) {
	e, err := vrec.Parse(env)
	if err != nil {
		return vrec.Refuse, nil, err
	}
	r, err := e.Record()
	if err != nil {
		return vrec.Refuse, nil, err
	}
	name, err := vrec.NameOf(r)
	if err != nil {
		return vrec.Refuse, nil, err
	}
	in := vrec.Held{Sequence: vrec.SequenceOf(r), Hash: vrec.Hash(e.Body)}
	x.mu.Lock()
	defer x.mu.Unlock()
	var held *vrec.Held
	old := x.names[name]
	if old != nil {
		held = &old.held
	}
	d, err := vrec.Supersedes(held, in, vrec.ExpiryOf(r), now)
	if err != nil || d == vrec.Same {
		return d, nil, err
	}
	l := Line{Mark: x.mark + 1, Carrier: carrier.String(), Envelope: env, Withdrawn: d == vrec.Withdraw}
	if err := x.journal.Append(l); err != nil {
		return vrec.Refuse, nil, err
	}
	var replaced *chainhash.Hash
	if old != nil && !old.dropped && old.carrier != carrier {
		c := old.carrier
		replaced = &c
	}
	if err := x.apply(l); err != nil {
		return vrec.Refuse, nil, err
	}
	return d, replaced, nil
}

// Drop marks the record a carrier holds as gone from storage. The name
// keeps its sequence. It reports whether the carrier held a name.
func (x *Index) Drop(carrier chainhash.Hash) (bool, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	n, ok := x.carrier[carrier]
	if !ok || x.names[n].dropped {
		return false, nil
	}
	l := Line{Mark: x.mark + 1, Carrier: carrier.String(), Drop: true}
	if err := x.journal.Append(l); err != nil {
		return false, err
	}
	return true, x.apply(l)
}

// Row is one record of the index, as a reader sees it.
type Row struct {
	Name      vrec.Name
	Record    vrec.Record
	Carrier   chainhash.Hash
	Mark      uint64
	Withdrawn bool
}

func (e *entry) row() Row {
	return Row{Name: e.name, Record: e.record, Carrier: e.carrier, Mark: e.mark, Withdrawn: e.withdrawn}
}

// inForce: taken while live, still stored and not expired at now.
func (e *entry) inForce(now time.Time) bool {
	return !e.withdrawn && !e.dropped && vrec.Live(e.record, now)
}

// Get is the record in force for a name at now, if any.
func (x *Index) Get(n vrec.Name, now time.Time) (Row, bool) {
	x.mu.RLock()
	defer x.mu.RUnlock()
	if e := x.names[n]; e != nil && e.inForce(now) {
		return e.row(), true
	}
	return Row{}, false
}

// List is the records of a network marked after a mark, in mark order:
// those in force at now, and with withdrawals also the stored records that
// withdrew a name. keep, when set, chooses among them.
func (x *Index) List(network [32]byte, after uint64, withdrawals bool, now time.Time, keep func(vrec.Name) bool) []Row {
	x.mu.RLock()
	defer x.mu.RUnlock()
	var out []Row
	for n, e := range x.names {
		if n.Network != network || e.mark <= after || (keep != nil && !keep(n)) {
			continue
		}
		if e.inForce(now) || (withdrawals && e.withdrawn && !e.dropped) {
			out = append(out, e.row())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Mark < out[j].Mark })
	return out
}

// Counts are the index's sizes at now: names kept, and records in force.
func (x *Index) Counts(now time.Time) (names, inForce int) {
	x.mu.RLock()
	defer x.mu.RUnlock()
	for _, e := range x.names {
		if e.inForce(now) {
			inForce++
		}
	}
	return len(x.names), inForce
}

// State is what a check of a record of network reads from the index at
// now: the sequences held, and the grant and the peering record under each
// name that was not withdrawn (the network's own, and those of other
// networks the host carries that name it).
func (x *Index) State(network [32]byte, owner [33]byte, now time.Time) *vrec.State {
	s := &vrec.State{Network: network, Owner: owner, Now: now, Held: x.Held, Grants: map[vrec.Name]*vrec.Grant{}, Peerings: map[vrec.Name]*vrec.Peering{}}
	x.mu.RLock()
	defer x.mu.RUnlock()
	for n, e := range x.names {
		if e.withdrawn || e.dropped {
			continue
		}
		switch r := e.record.(type) {
		case *vrec.Grant:
			if n.Network == network {
				s.Grants[n] = r
			}
		case *vrec.Peering:
			if n.Network == network || r.Peer == network {
				s.Peerings[n] = r
			}
		}
	}
	return s
}

// Waiting reports whether a route record's authority is not held at now.
func (x *Index) Waiting(r *vrec.Route, now time.Time) bool {
	s := &vrec.State{Network: r.Network, Now: now, Grants: map[vrec.Name]*vrec.Grant{}, Peerings: map[vrec.Name]*vrec.Peering{}}
	x.mu.RLock()
	gn := vrec.Name{Network: r.Network, Kind: vrec.KindGrant, Subject: r.Gateway}
	if e := x.names[gn]; e != nil && !e.withdrawn && !e.dropped {
		s.Grants[gn] = e.record.(*vrec.Grant)
	}
	if n, err := vrec.NameOf(r); err == nil && n.Authority == vrec.EvidencePeering {
		for _, pn := range []vrec.Name{{Network: r.Network, Kind: vrec.KindPeering, Peer: n.Peer}, {Network: n.Peer, Kind: vrec.KindPeering, Peer: r.Network}} {
			if e := x.names[pn]; e != nil && !e.withdrawn && !e.dropped {
				s.Peerings[pn] = e.record.(*vrec.Peering)
			}
		}
	}
	x.mu.RUnlock()
	return vrec.Authorized(r, s) != nil
}

var errNoStorage = errors.New("vmod: storage is not restored yet")
