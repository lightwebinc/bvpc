package vcli

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/producer"
	"github.com/lightwebinc/bcommon/publish"
)

// maxSheet bounds a sheet's stamps: its proof travels whole with every
// record (vrec.MaxProof).
const maxSheet = 1023

// maxSheetFile bounds a sheet handed to sheet add.
const maxSheetFile = 1 << 20

// tracked remembers whether a submission was accepted, so a mint that fails
// afterwards knows whether its coin may have been spent.
type tracked struct {
	publish.Settler
	submitted bool
}

func (t *tracked) Submit(ctx context.Context, tx *transaction.Transaction) error {
	err := t.Settler.Submit(ctx, tx)
	if err == nil || errors.Is(err, publish.ErrUnresolved) {
		t.submitted = true
	}
	return err
}

// node is the chain a sheet is mined on.
type node struct {
	asset   *nodeapi.Asset
	settler publish.Settler
	// headers, when set, is the header source the sheet's proof is checked
	// against before the sheet is kept as usable.
	headers chaintracker.ChainTracker
	note    func(format string, args ...any)
}

func (h *home) payer(n node, tip uint32, s publish.Settler) *producer.Payer {
	sg := h.w.Signer()
	return &producer.Payer{Pool: h.w.Pool, Tip: tip, Keys: map[string]*bwallet.Signer{sg.IdentityHex(): sg},
		Settler: s, Asset: n.asset, Fees: mint.LegacyFees, Note: n.note}
}

// checkRoot holds a sheet's proof to the header source.
func checkRoot(ctx context.Context, headers chaintracker.ChainTracker, tx *transaction.Transaction) error {
	if tx.MerklePath == nil {
		return errors.New("the sheet has no Merkle path: it is not mined")
	}
	root, err := tx.MerklePath.ComputeRoot(tx.TxID())
	if err != nil {
		return err
	}
	ok, err := headers.IsValidRootForHeight(ctx, root, tx.MerklePath.BlockHeight)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("the header source holds another root at height %d", tx.MerklePath.BlockHeight)
	}
	return nil
}

// finish keeps a mined sheet: its change goes back to the home's coin and
// its proof is written down.
func (h *home) finish(ctx context.Context, n node, p *producer.Payer, i int, tx *transaction.Transaction, mp *transaction.MerklePath, height uint32) error {
	tx.MerklePath = mp
	p.Change(tx, height, mp)
	if n.headers != nil {
		if err := checkRoot(ctx, n.headers, tx); err != nil {
			return fmt.Errorf("sheet %s: %w; it stays pending", tx.TxID(), err)
		}
	}
	r := &h.st.Sheets[i]
	r.Pending, r.FeeInput, r.BUMP, r.Height = false, nil, mp.Hex(), height
	return h.save()
}

// mintSheet mints one sheet of record stamps from the home's coin and
// waits for its proof. A sheet sent earlier and not proven yet is waited
// for first, and nothing new is minted until it is.
func (h *home) mintSheet(ctx context.Context, n node, outputs int, sats uint64) (*sheetRec, error) {
	if outputs < 1 || outputs > maxSheet || sats < 1 {
		return nil, fmt.Errorf("a sheet holds 1 to %d stamps of at least 1 satoshi", maxSheet)
	}
	for i := range h.st.Sheets {
		if r := &h.st.Sheets[i]; r.Pending {
			tx, err := r.transaction()
			if err != nil {
				return nil, err
			}
			p := h.payer(n, 0, nil)
			mp, height, err := p.Await(ctx, "sheet", tx)
			if err != nil {
				return nil, fmt.Errorf("sheet %s was sent and is not mined yet: %w", r.Txid, err)
			}
			if err := h.finish(ctx, n, p, i, tx, mp, height); err != nil {
				return nil, err
			}
			return r, nil
		}
	}
	tip, err := n.asset.BestHeader(ctx)
	if err != nil {
		return nil, fmt.Errorf("the node's tip: %w", err)
	}
	lock, err := h.stampLock(ctx)
	if err != nil {
		return nil, err
	}
	settler := &tracked{Settler: n.settler}
	p := h.payer(n, tip.Height, settler)
	fees := mint.LegacyFees
	fee, err := fees.For(1024 + 64*outputs)
	if err != nil {
		return nil, err
	}
	in, err := p.TakeAtLeast(ctx, uint64(outputs)*sats+max(fee, fees.Floor)+1) //nolint:gosec // bounded above
	if err != nil {
		return nil, fmt.Errorf("the home's coin: %w", err)
	}
	giveBack := true
	defer func() {
		if giveBack {
			p.GiveBack()
		}
	}()
	change, err := h.w.Signer().FundScript()
	if err != nil {
		return nil, err
	}
	tree, err := mint.FundingTree(lock, outputs, sats, in, change, fees)
	if err != nil {
		return nil, err
	}
	rec := sheetRec{Txid: tree.TxID().String(), Tx: tree.Hex(), Pending: true, Outputs: outputs, Satoshis: sats}
	if o, ok := p.Reserved(in); ok {
		rec.FeeInput = &o
	}
	h.st.Sheets = append(h.st.Sheets, rec)
	i := len(h.st.Sheets) - 1
	if err := h.save(); err != nil {
		h.st.Sheets = h.st.Sheets[:i]
		return nil, err
	}
	mp, height, err := p.SettleAndWait(ctx, "sheet", tree)
	if err != nil {
		if !settler.submitted {
			h.st.Sheets = h.st.Sheets[:i]
			return nil, errors.Join(err, h.save())
		}
		giveBack = false
		return nil, fmt.Errorf("%w; the sheet was sent and is kept pending: run sheet mint again to wait for it", err)
	}
	giveBack = false
	if err := h.finish(ctx, n, p, i, tree, mp, height); err != nil {
		return nil, err
	}
	return &h.st.Sheets[i], nil
}

// addSheet keeps a sheet another tool mined: BEEF that holds the sheet
// with its Merkle path. Its stamps are the outputs from 0 that carry this
// home's record stamp lock; the proof is held to the header source.
func (h *home) addSheet(ctx context.Context, beef []byte, headers chaintracker.ChainTracker) (*sheetRec, error) {
	_, tx, _, err := guard.ParseBEEFWithin(beef, maxSheetFile, guard.DefaultLimits())
	if err != nil || tx == nil {
		return nil, fmt.Errorf("not BEEF that holds a sheet: %v", err)
	}
	if err := checkRoot(ctx, headers, tx); err != nil {
		return nil, err
	}
	lock, err := h.stampLock(ctx)
	if err != nil {
		return nil, err
	}
	rec := sheetRec{Txid: tx.TxID().String(), Tx: tx.Hex(), BUMP: tx.MerklePath.Hex(), Height: tx.MerklePath.BlockHeight}
	for _, o := range tx.Outputs {
		if o.LockingScript == nil || !bytes.Equal(*o.LockingScript, *lock) || (rec.Outputs > 0 && o.Satoshis != rec.Satoshis) {
			break
		}
		rec.Outputs, rec.Satoshis = rec.Outputs+1, o.Satoshis
	}
	if rec.Outputs == 0 {
		return nil, errors.New("output 0 is not a record stamp of this home's identity")
	}
	for i := range h.st.Sheets {
		if h.st.Sheets[i].Txid == rec.Txid {
			return nil, fmt.Errorf("sheet %s is already in the home", rec.Txid)
		}
	}
	h.st.Sheets = append(h.st.Sheets, rec)
	if err := h.save(); err != nil {
		h.st.Sheets = h.st.Sheets[:len(h.st.Sheets)-1]
		return nil, err
	}
	return &h.st.Sheets[len(h.st.Sheets)-1], nil
}
