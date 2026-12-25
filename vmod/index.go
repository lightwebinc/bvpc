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
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"

	"github.com/lightwebinc/bvpc/vrec"
)

// JournalFile is the journal's file in the state directory.
const JournalFile = "bvpc-v1.jsonl"

// CompactSlack is how many lines beyond two a name a journal may hold
// before it is written again with one line a name.
const CompactSlack = 1024

// Floor is a name with the sequence and hash kept for it, and no record:
// what is left of a record whose carrier the host no longer stores.
type Floor struct {
	Network   string `json:"net"`
	Kind      uint8  `json:"kind"`
	Subject   string `json:"subj,omitempty"`
	Authority uint8  `json:"auth,omitempty"`
	Peer      string `json:"peer,omitempty"`
	Sequence  uint64 `json:"seq"`
	Hash      string `json:"hash"`
}

func floorOf(n vrec.Name, h vrec.Held) *Floor {
	f := &Floor{Network: hex.EncodeToString(n.Network[:]), Kind: n.Kind, Authority: n.Authority, Sequence: h.Sequence, Hash: hex.EncodeToString(h.Hash[:])}
	if n.Subject != ([33]byte{}) {
		f.Subject = hex.EncodeToString(n.Subject[:])
	}
	if n.Peer != ([32]byte{}) {
		f.Peer = hex.EncodeToString(n.Peer[:])
	}
	return f
}

func (f *Floor) read() (vrec.Name, vrec.Held, error) {
	n := vrec.Name{Kind: f.Kind, Authority: f.Authority}
	h := vrec.Held{Sequence: f.Sequence}
	for _, x := range []struct {
		dst []byte
		src string
		opt bool
	}{{n.Network[:], f.Network, false}, {n.Subject[:], f.Subject, true}, {n.Peer[:], f.Peer, true}, {h.Hash[:], f.Hash, false}} {
		if x.src == "" && x.opt {
			continue
		}
		b, err := hex.DecodeString(x.src)
		if err != nil || len(b) != len(x.dst) {
			return n, h, fmt.Errorf("a floor's %q is not %d bytes of hex", x.src, len(x.dst))
		}
		copy(x.dst, b)
	}
	return n, h, nil
}

// Line is one journal line. The first line of a journal names the host
// identifier marks are counted under. Every other line is one change: a
// record taken (its envelope and its carrier), a carrier dropped, or a
// floor.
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
	// At is when the record was taken, in unix seconds.
	At int64 `json:"t,omitempty"`
	// Drop says the carrier left the host's storage: its record keeps its
	// name's sequence and is answered no more.
	Drop bool `json:"d,omitempty"`
	// Floor is a name whose record is gone: only its sequence is kept.
	Floor *Floor `json:"f,omitempty"`
}

// Journal is where the lines live. Append is durable when it returns.
type Journal interface {
	// Load returns the host identifier and every line after the first.
	Load() (host string, lines []Line, err error)
	Append(l Line) error
	// Rewrite replaces the journal's lines with the ones given, keeping
	// the host identifier, in one step: after a crash the journal is the
	// old one or the new one.
	Rewrite(lines []Line) error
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
	return m.host, slices.Clone(m.Lines), nil
}

// Append implements Journal.
func (m *MemoryJournal) Append(l Line) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Lines = append(m.Lines, l)
	return nil
}

// Rewrite implements Journal.
func (m *MemoryJournal) Rewrite(lines []Line) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Lines = slices.Clone(lines)
	return nil
}

// FileJournal is the journal as a file that is appended to, and replaced
// whole by a rename when it is written again (Rewrite). Each line is
// written and synced before Append returns. A last line cut short by a
// crash is cut off on load; any other line that does not parse stops the
// load, because a line skipped could lower a name's sequence.
type FileJournal struct {
	Path string
	mu   sync.Mutex
	f    *os.File
	host string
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

func writeLine(f *os.File, l Line) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return err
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
		if err := writeLine(j.f, Line{Host: id}); err != nil {
			return "", nil, err
		}
		j.host = id
		return id, nil, j.f.Sync()
	}
	if lines[0].Host == "" {
		return "", nil, fmt.Errorf("%s: the first line names no host identifier", j.Path)
	}
	j.host = lines[0].Host
	return j.host, lines[1:], nil
}

// Append implements Journal.
func (j *FileJournal) Append(l Line) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.open(); err != nil {
		return err
	}
	if err := writeLine(j.f, l); err != nil {
		return err
	}
	return j.f.Sync()
}

// Rewrite implements Journal: the lines are written to a file beside the
// journal, synced, and renamed over it.
func (j *FileJournal) Rewrite(lines []Line) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.host == "" {
		return errors.New("vmod: the journal was not loaded")
	}
	tmp := j.Path + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	err = enc.Encode(Line{Host: j.host})
	for i := 0; err == nil && i < len(lines); i++ {
		err = enc.Encode(lines[i])
	}
	if err == nil {
		err = w.Flush()
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, j.Path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if d, derr := os.Open(filepath.Dir(j.Path)); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	if j.f != nil {
		_ = j.f.Close()
		j.f = nil
	}
	return j.open()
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
// sequence it took, or only that record's sequence and hash.
type entry struct {
	name    vrec.Name
	held    vrec.Held
	record  vrec.Record
	env     []byte
	carrier chainhash.Hash
	mark    uint64
	at      int64
	// withdrawn: the record had expired when taken. dropped: its carrier
	// left storage, and record and env are nil. Either way the sequence
	// stays and the record is not in force.
	withdrawn bool
	dropped   bool
}

// network is the names of one network, and its entries in mark order: the
// owner's records (the network record, grants, peering records) and the
// gateways' route records, apart.
type netIndex struct {
	names  map[vrec.Name]*entry
	owner  []*entry
	routes []*entry
}

func (n *netIndex) list(kind uint8) *[]*entry {
	if kind == vrec.KindRoute {
		return &n.routes
	}
	return &n.owner
}

// Index holds one record a name, for every network a host carries. It
// keeps the rules of replacement: the highest sequence wins, a lower one
// and a different record under the same one are refused, and a name whose
// record was withdrawn or dropped keeps its sequence. It is safe for
// concurrent use.
type Index struct {
	mu      sync.RWMutex
	journal Journal
	host    string
	mark    uint64
	nets    map[[32]byte]*netIndex
	carrier map[chainhash.Hash]*entry
	names   int
	// lines counts the journal's lines since it was last written whole.
	lines int
}

// NewIndex makes an empty index over a journal. Load fills it.
func NewIndex(j Journal) *Index {
	return &Index{journal: j, nets: map[[32]byte]*netIndex{}, carrier: map[chainhash.Hash]*entry{}}
}

// Load reads the journal into the index, writes the journal again with
// one line a name when it holds more, and returns how many names it
// holds.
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
	x.lines = len(lines)
	if x.lines > x.names {
		if err := x.compact(); err != nil {
			return 0, err
		}
	}
	return x.names, nil
}

// Host is the identifier marks are counted under.
func (x *Index) Host() string {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.host
}

// Mark is the mark of the last change.
func (x *Index) Mark() uint64 {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.mark
}

// place puts an entry under its name, at the end of its network's list:
// its mark is the highest.
func (x *Index) place(e *entry) {
	n := x.nets[e.name.Network]
	if n == nil {
		n = &netIndex{names: map[vrec.Name]*entry{}}
		x.nets[e.name.Network] = n
	}
	l := n.list(e.name.Kind)
	if old := n.names[e.name]; old != nil {
		if !old.dropped {
			delete(x.carrier, old.carrier)
		}
		if i := slices.Index(*l, old); i >= 0 {
			*l = slices.Delete(*l, i, i+1)
		}
	} else {
		x.names++
	}
	n.names[e.name] = e
	*l = append(*l, e)
	if !e.dropped {
		x.carrier[e.carrier] = e
	}
}

func (x *Index) apply(l Line) error {
	if l.Mark <= x.mark {
		return fmt.Errorf("mark %d after %d", l.Mark, x.mark)
	}
	if l.Floor != nil {
		name, held, err := l.Floor.read()
		if err != nil {
			return err
		}
		x.mark = l.Mark
		x.place(&entry{name: name, held: held, mark: l.Mark, dropped: true})
		return nil
	}
	id, err := chainhash.NewHashFromHex(l.Carrier)
	if err != nil {
		return err
	}
	if l.Drop {
		x.mark = l.Mark
		if e := x.carrier[*id]; e != nil {
			x.place(&entry{name: e.name, held: e.held, mark: l.Mark, dropped: true})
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
	x.mark = l.Mark
	x.place(&entry{name: name, held: vrec.Held{Sequence: vrec.SequenceOf(r), Hash: vrec.Hash(e.Body)}, record: r, env: l.Envelope,
		carrier: *id, mark: l.Mark, at: l.At, withdrawn: l.Withdrawn})
	return nil
}

// write appends a change to the journal and applies it, and writes the
// journal again when it has grown past its bound.
func (x *Index) write(l Line) error {
	if err := x.journal.Append(l); err != nil {
		return err
	}
	if err := x.apply(l); err != nil {
		return err
	}
	if x.lines++; x.lines > 2*x.names+CompactSlack {
		return x.compact()
	}
	return nil
}

// compact writes the journal again with one line a name, in mark order:
// the record in force with its carrier, or the name's floor.
func (x *Index) compact() error {
	lines := make([]Line, 0, x.names)
	for _, n := range x.nets {
		for _, e := range n.names {
			if e.dropped {
				lines = append(lines, Line{Mark: e.mark, Floor: floorOf(e.name, e.held)})
				continue
			}
			lines = append(lines, Line{Mark: e.mark, Carrier: e.carrier.String(), Envelope: e.env, Withdrawn: e.withdrawn, At: e.at})
		}
	}
	sort.Slice(lines, func(i, j int) bool { return lines[i].Mark < lines[j].Mark })
	if err := x.journal.Rewrite(lines); err != nil {
		return err
	}
	x.lines = len(lines)
	return nil
}

func (x *Index) entry(n vrec.Name) *entry {
	if net := x.nets[n.Network]; net != nil {
		return net.names[n]
	}
	return nil
}

// Held is what the index keeps for a name, or nil.
func (x *Index) Held(n vrec.Name) *vrec.Held {
	x.mu.RLock()
	defer x.mu.RUnlock()
	if e := x.entry(n); e != nil {
		h := e.held
		return &h
	}
	return nil
}

// Stored reports whether the index holds a name's record with its
// carrier, and not only its sequence.
func (x *Index) Stored(n vrec.Name) bool {
	x.mu.RLock()
	defer x.mu.RUnlock()
	e := x.entry(n)
	return e != nil && !e.dropped
}

// Holds reports whether a carrier is the one a name's record is kept in.
func (x *Index) Holds(carrier chainhash.Hash) bool {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.carrier[carrier] != nil
}

// Take puts a record's envelope under its name by the rules of
// replacement, at the clock now. The record must name network, the
// network of the topic it arrived on (vrec.ErrNetwork). It returns the
// decision and, when a stored record was replaced, that record's carrier.
// A lower sequence is vrec.ErrSequence and a different record under the
// held sequence is vrec.ErrDifferent. The record held, when its carrier is
// no longer stored, is taken again with the new carrier. The change is in
// the journal before Take returns.
func (x *Index) Take(network [32]byte, env []byte, carrier chainhash.Hash, now time.Time) (vrec.Decision, *chainhash.Hash, error) {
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
	if name.Network != network {
		return vrec.Refuse, nil, fmt.Errorf("%w: the record is for %x", vrec.ErrNetwork, name.Network[:8])
	}
	in := vrec.Held{Sequence: vrec.SequenceOf(r), Hash: vrec.Hash(e.Body)}
	x.mu.Lock()
	defer x.mu.Unlock()
	var held *vrec.Held
	old := x.entry(name)
	if old != nil {
		held = &old.held
	}
	d, err := vrec.Supersedes(held, in, vrec.ExpiryOf(r), now)
	if err != nil {
		return d, nil, err
	}
	if d == vrec.Same {
		if !old.dropped {
			return d, nil, nil
		}
		if d = vrec.Take; vrec.Expired(vrec.ExpiryOf(r), now) {
			d = vrec.Withdraw
		}
	}
	var replaced *chainhash.Hash
	if old != nil && !old.dropped && old.carrier != carrier {
		c := old.carrier
		replaced = &c
	}
	if err := x.write(Line{Mark: x.mark + 1, Carrier: carrier.String(), Envelope: env, Withdrawn: d == vrec.Withdraw, At: now.Unix()}); err != nil {
		return vrec.Refuse, nil, err
	}
	return d, replaced, nil
}

// Drop keeps only the sequence of the record a carrier holds: the carrier
// left storage. It reports whether the carrier held a name.
func (x *Index) Drop(carrier chainhash.Hash) (bool, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.carrier[carrier] == nil {
		return false, nil
	}
	return true, x.write(Line{Mark: x.mark + 1, Carrier: carrier.String(), Drop: true})
}

// Gone is a carrier whose record Expire dropped.
type Gone struct {
	Network [32]byte
	Carrier chainhash.Hash
}

// Expire drops every record that expired, or was taken as a withdrawal,
// more than keep before now: each keeps its name's sequence. It returns
// their carriers, which the caller deletes from storage.
func (x *Index) Expire(now time.Time, keep time.Duration) ([]Gone, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	var gone []Gone
	for id, e := range x.carrier {
		end := int64(min(vrec.ExpiryOf(e.record), 1<<62)) //nolint:gosec // bounded
		if e.withdrawn {
			end = e.at
		}
		if now.Unix()-end > int64(keep/time.Second) {
			gone = append(gone, Gone{Network: e.name.Network, Carrier: id})
		}
	}
	for _, g := range gone {
		if err := x.write(Line{Mark: x.mark + 1, Carrier: g.Carrier.String(), Drop: true}); err != nil {
			return nil, err
		}
	}
	return gone, nil
}

// Row is one record of the index, as a reader sees it.
type Row struct {
	Name      vrec.Name
	Record    vrec.Record
	Carrier   chainhash.Hash
	Mark      uint64
	Withdrawn bool
}

// Scan calls fn with the stored records of one network marked after a
// mark, in mark order, until fn returns false: the owner's records, or the
// route records. It reads no other network's entries. fn must not call
// the index.
func (x *Index) Scan(network [32]byte, routes bool, after uint64, fn func(Row) bool) {
	x.mu.RLock()
	defer x.mu.RUnlock()
	n := x.nets[network]
	if n == nil {
		return
	}
	l := n.owner
	if routes {
		l = n.routes
	}
	// The list is in mark order: start past the mark.
	i := sort.Search(len(l), func(i int) bool { return l[i].mark > after })
	for _, e := range l[i:] {
		if e.dropped {
			continue
		}
		if !fn(Row{Name: e.name, Record: e.record, Carrier: e.carrier, Mark: e.mark, Withdrawn: e.withdrawn}) {
			return
		}
	}
}

// Counts are the index's sizes at now: names kept, records stored, and
// records in force.
func (x *Index) Counts(now time.Time) (names, stored, inForce int) {
	x.mu.RLock()
	defer x.mu.RUnlock()
	for _, e := range x.carrier {
		if !e.withdrawn && vrec.Live(e.record, now) {
			inForce++
		}
	}
	return x.names, len(x.carrier), inForce
}

// State is what a check of a record of network reads from the index at
// now: the sequences held, and the grant and the peering record stored
// under each name that was not withdrawn, the space the network record in
// force declares (the network's own, and the
// records of its peers that name it, when the host carries them). It reads
// the network's own records and one name of each peer, no more.
func (x *Index) State(network [32]byte, owner [33]byte, now time.Time) *vrec.State {
	s := &vrec.State{Network: network, Owner: owner, Now: now, Held: x.Held, Grants: map[vrec.Name]*vrec.Grant{}, Peerings: map[vrec.Name]*vrec.Peering{}}
	x.mu.RLock()
	defer x.mu.RUnlock()
	n := x.nets[network]
	if n == nil {
		return s
	}
	for _, e := range n.owner {
		if e.withdrawn || e.dropped {
			continue
		}
		switch r := e.record.(type) {
		case *vrec.Network:
			s.Space = r.Space
		case *vrec.Grant:
			s.Grants[e.name] = r
		case *vrec.Peering:
			s.Peerings[e.name] = r
			theirs := vrec.Name{Network: r.Peer, Kind: vrec.KindPeering, Peer: network}
			if t := x.entry(theirs); t != nil && !t.withdrawn && !t.dropped {
				s.Peerings[theirs] = t.record.(*vrec.Peering)
			}
		}
	}
	return s
}

var errNoStorage = errors.New("vmod: storage is not restored yet")
