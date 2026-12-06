package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Darsua/ironseal/internal/crypto"
	"github.com/Darsua/ironseal/internal/tpm"
)

const (
	FileSaveCurrent = "save.current"
	FileSavePending = "save.pending"
	FilePendingTmp  = "save.pending.tmp"
	FileChainLog    = "chain.log"
	FileBrokerMeta  = "broker.json"
)

var (
	ErrRollbackDetected = errors.New("rollback attack detected: save counter lags TPM monotonic counter")
	ErrMetaMismatch     = errors.New("sealed metadata mismatch")
	ErrFaultInjected    = errors.New("simulated crash fault injected")
)

type CrashFault int

const (
	FaultNone CrashFault = iota
	FaultBeforeNVIncrement
	FaultAfterNVIncrementBeforeRename
	FaultAfterRenameBeforeChainLog
	FaultTornChainLog
)

type InitConfig struct {
	BrokerDir string
	SaveDir   string
	NVIndex   uint32
	EpochK    uint32
	AlgID     uint8
	Mode      uint8
}

type BrokerMeta struct {
	CampaignID  string `json:"campaign_id"`
	NVIndex     uint32 `json:"nv_index"`
	NVName      string `json:"nv_name"`
	NVPublic    string `json:"nv_public"`
	BaseCtr     uint64 `json:"base_ctr"`
	EpochK      uint32 `json:"epoch_k"`
	AlgID       uint8  `json:"alg_id"`
	Mode        uint8  `json:"mode"`
	GenesisHash string `json:"genesis_hash"`
	NVAuth      string `json:"nv_auth"`
	CampAuth    string `json:"camp_auth"`
	AKAuth      string `json:"ak_auth"`
	AKPub       string `json:"ak_pub"`
	AKPriv      string `json:"ak_priv"`
}

type decodedBroker struct {
	campaignID  [16]byte
	nvIndex     uint32
	nvName      []byte
	nvPublic    []byte
	baseCtr     uint64
	epochK      uint32
	algID       uint8
	mode        uint8
	genesisHash [32]byte
	nvAuth      []byte
	campAuth    []byte
	akAuth      []byte
	akPub       []byte
	akPriv      []byte
}

func (d *decodedBroker) wipe() {
	clear(d.nvAuth)
	clear(d.campAuth)
	clear(d.akAuth)
}

type SaveMetrics struct {
	Seq              uint64        `json:"seq"`
	Ctr              uint64        `json:"ctr"`
	EpochIncremented bool          `json:"epoch_incremented"`
	EnvelopeBytes    int           `json:"envelope_bytes"`
	KeyDeriveTime    time.Duration `json:"key_derive_ns"`
	CommitChainTime  time.Duration `json:"commit_chain_ns"`
	AEADTime         time.Duration `json:"aead_ns"`
	TPMSealTime      time.Duration `json:"tpm_seal_ns"`
	TPMIncrementTime time.Duration `json:"tpm_increment_ns"`
	DiskSyncTime     time.Duration `json:"disk_sync_ns"`
	TotalTime        time.Duration `json:"total_ns"`
}

type LoadMetrics struct {
	Seq                uint64        `json:"seq"`
	Ctr                uint64        `json:"ctr"`
	RecoveredFromCrash bool          `json:"recovered_from_crash"`
	HealedChainLog     bool          `json:"healed_chain_log"`
	TPMReadTime        time.Duration `json:"tpm_read_ns"`
	TPMUnsealTime      time.Duration `json:"tpm_unseal_ns"`
	AEADTime           time.Duration `json:"aead_ns"`
	ChainVerifyTime    time.Duration `json:"chain_verify_ns"`
	TotalTime          time.Duration `json:"total_ns"`
}

type Session struct {
	backend    tpm.Backend
	brokerDir  string
	saveDir    string
	meta       decodedBroker
	epochKey   [32]byte
	sealedPub  []byte
	sealedPriv []byte
	seq        uint64
	ctr        uint64
	tipHash    [32]byte

	// Fault controls deterministic crash-point testing (FaultNone in normal operation).
	Fault CrashFault
}

func (s *Session) Close() {
	clear(s.epochKey[:])
	s.meta.wipe()
}

func (s *Session) Seq() uint64         { return s.seq }
func (s *Session) Ctr() uint64         { return s.ctr }
func (s *Session) TipHash() [32]byte   { return s.tipHash }
func (s *Session) Genesis() [32]byte   { return s.meta.genesisHash }
func (s *Session) CampaignID() [16]byte { return s.meta.campaignID }
func (s *Session) NVIndex() uint32     { return s.meta.nvIndex }
func (s *Session) EpochK() uint32      { return s.meta.epochK }
func (s *Session) AlgID() uint8        { return s.meta.algID }
func (s *Session) Mode() uint8         { return s.meta.mode }

func Init(backend tpm.Backend, cfg InitConfig, initialState []byte) (*Session, *SaveMetrics, error) {
	t0 := time.Now()
	if cfg.EpochK == 0 {
		cfg.EpochK = 1
	}
	if cfg.AlgID == 0 {
		cfg.AlgID = crypto.AlgXChaCha20Poly1305
	}
	if cfg.Mode == 0 {
		cfg.Mode = crypto.ModePolicyNV
	}
	if err := os.MkdirAll(cfg.BrokerDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("mkdir broker dir: %w", err)
	}
	if err := os.MkdirAll(cfg.SaveDir, 0o755); err != nil {
		return nil, nil, fmt.Errorf("mkdir save dir: %w", err)
	}

	var cid [16]byte
	if _, err := rand.Read(cid[:]); err != nil {
		return nil, nil, err
	}
	nvAuth, err := mixRandAuth32(backend)
	if err != nil {
		return nil, nil, err
	}
	campAuth, err := mixRandAuth32(backend)
	if err != nil {
		return nil, nil, err
	}
	akAuth, err := mixRandAuth32(backend)
	if err != nil {
		return nil, nil, err
	}

	akPub, akPriv, err := backend.CreateRestrictedAK(akAuth[:])
	if err != nil {
		return nil, nil, err
	}
	akPubHash := sha256.Sum256(akPub)

	tInc := time.Now()
	baseCtr, nvName, nvPubRaw, err := backend.DefineCounter(cfg.NVIndex, nvAuth[:])
	if err != nil {
		return nil, nil, err
	}
	incDur := time.Since(tInc)

	h0 := crypto.ComputeGenesisHash(crypto.GenesisParams{
		CampaignID: cid,
		NVIndex:    cfg.NVIndex,
		NVName:     nvName,
		BaseCtr:    baseCtr,
		EpochK:     cfg.EpochK,
		AlgID:      cfg.AlgID,
		Mode:       cfg.Mode,
		AKPubHash:  akPubHash,
	})

	epochKey, err := mixRand32(backend)
	if err != nil {
		return nil, nil, err
	}

	sp := crypto.SealedPayload{
		EpochKey:    epochKey,
		CampaignID:  cid,
		GenesisHash: h0,
		BaseCtr:     baseCtr,
		NVIndex:     cfg.NVIndex,
		EpochK:      cfg.EpochK,
		AlgID:       cfg.AlgID,
		Mode:        cfg.Mode,
	}
	tSeal := time.Now()
	sealedPub, sealedPriv, err := backend.SealEpoch(cfg.Mode, cfg.NVIndex, nvName, baseCtr, campAuth[:], sp.Marshal())
	if err != nil {
		return nil, nil, err
	}
	sealDur := time.Since(tSeal)

	sess := &Session{
		backend:   backend,
		brokerDir: cfg.BrokerDir,
		saveDir:   cfg.SaveDir,
		meta: decodedBroker{
			campaignID:  cid,
			nvIndex:     cfg.NVIndex,
			nvName:      nvName,
			nvPublic:    nvPubRaw,
			baseCtr:     baseCtr,
			epochK:      cfg.EpochK,
			algID:       cfg.AlgID,
			mode:        cfg.Mode,
			genesisHash: h0,
			nvAuth:      append([]byte(nil), nvAuth[:]...),
			campAuth:    append([]byte(nil), campAuth[:]...),
			akAuth:      append([]byte(nil), akAuth[:]...),
			akPub:       akPub,
			akPriv:      akPriv,
		},
		epochKey:   epochKey,
		sealedPub:  sealedPub,
		sealedPriv: sealedPriv,
		seq:        0,
		ctr:        baseCtr,
		tipHash:    h0,
	}

	// Build initial save (seq=1, ctr=baseCtr).
	envBytes, rec, m, err := sess.buildEnvelope(initialState, 1, baseCtr, false, epochKey, sealedPub, sealedPriv)
	if err != nil {
		return nil, nil, err
	}
	m.TPMSealTime = sealDur
	m.TPMIncrementTime = incDur

	tDisk := time.Now()
	// Write broker.json (0600), chain.log, and save.current atomically.
	if err := writeBrokerMeta(filepath.Join(cfg.BrokerDir, FileBrokerMeta), sess.meta); err != nil {
		return nil, nil, err
	}
	hdr := crypto.MarshalChainLogHeader(h0)
	recRaw := rec.Marshal()
	chainInit := make([]byte, len(hdr)+len(recRaw))
	copy(chainInit, hdr[:])
	copy(chainInit[len(hdr):], recRaw[:])
	if err := writeFileAtomic(filepath.Join(cfg.SaveDir, FileChainLog), chainInit, 0o644); err != nil {
		return nil, nil, err
	}
	if err := writeFileAtomic(filepath.Join(cfg.SaveDir, FileSaveCurrent), envBytes, 0o644); err != nil {
		return nil, nil, err
	}
	m.DiskSyncTime = time.Since(tDisk)
	m.TotalTime = time.Since(t0)

	sess.seq = 1
	sess.ctr = baseCtr
	sess.tipHash = rec.EntryHash
	return sess, m, nil
}

func (s *Session) Save(plaintext []byte, checkpoint bool) (*SaveMetrics, error) {
	t0 := time.Now()
	nextSeq := s.seq + 1
	epochBoundary := crypto.IsEpochBoundary(nextSeq, s.meta.epochK, checkpoint)
	nextCtr := s.ctr
	if epochBoundary {
		nextCtr = s.ctr + 1
	}

	nextEpochKey := s.epochKey
	nextSealedPub := s.sealedPub
	nextSealedPriv := s.sealedPriv
	var sealDur time.Duration

	if epochBoundary && s.meta.mode == crypto.ModePolicyNV {
		var err error
		nextEpochKey, err = mixRand32(s.backend)
		if err != nil {
			return nil, err
		}
		sp := crypto.SealedPayload{
			EpochKey:    nextEpochKey,
			CampaignID:  s.meta.campaignID,
			GenesisHash: s.meta.genesisHash,
			BaseCtr:     s.meta.baseCtr,
			NVIndex:     s.meta.nvIndex,
			EpochK:      s.meta.epochK,
			AlgID:       s.meta.algID,
			Mode:        s.meta.mode,
		}
		tSeal := time.Now()
		nextSealedPub, nextSealedPriv, err = s.backend.SealEpoch(
			s.meta.mode, s.meta.nvIndex, s.meta.nvName, nextCtr, s.meta.campAuth, sp.Marshal(),
		)
		if err != nil {
			clear(nextEpochKey[:])
			return nil, err
		}
		sealDur = time.Since(tSeal)
	}

	envBytes, rec, m, err := s.buildEnvelope(plaintext, nextSeq, nextCtr, checkpoint, nextEpochKey, nextSealedPub, nextSealedPriv)
	if err != nil {
		if epochBoundary && s.meta.mode == crypto.ModePolicyNV {
			clear(nextEpochKey[:])
		}
		return nil, err
	}
	m.EpochIncremented = epochBoundary
	m.TPMSealTime = sealDur

	pendingPath := filepath.Join(s.saveDir, FileSavePending)
	currentPath := filepath.Join(s.saveDir, FileSaveCurrent)
	chainPath := filepath.Join(s.saveDir, FileChainLog)

	// Step 1: Atomically stage save.pending (via save.pending.tmp -> fsync -> rename -> dir fsync).
	tDisk1 := time.Now()
	if err := writeFileAtomicNamed(filepath.Join(s.saveDir, FilePendingTmp), pendingPath, envBytes, 0o644); err != nil {
		return nil, err
	}
	diskDur := time.Since(tDisk1)

	if s.Fault == FaultBeforeNVIncrement {
		return nil, ErrFaultInjected
	}

	// Step 2: Advance hardware TPM monotonic counter on epoch boundary.
	if epochBoundary {
		tInc := time.Now()
		if err := s.backend.IncrementCounter(s.meta.nvIndex, s.meta.nvAuth); err != nil {
			_ = os.Remove(pendingPath)
			return nil, err
		}
		m.TPMIncrementTime = time.Since(tInc)
	}

	if s.Fault == FaultAfterNVIncrementBeforeRename {
		return nil, ErrFaultInjected
	}

	// Step 3: Atomically promote save.pending -> save.current.
	tDisk2 := time.Now()
	if err := os.Rename(pendingPath, currentPath); err != nil {
		return nil, fmt.Errorf("promote pending -> current: %w", err)
	}
	if err := syncDir(s.saveDir); err != nil {
		return nil, err
	}

	if s.Fault == FaultAfterRenameBeforeChainLog {
		return nil, ErrFaultInjected
	}

	// Step 4: Append 113-byte record to chain.log + fsync.
	recRaw := rec.Marshal()
	if s.Fault == FaultTornChainLog {
		// Write only the first 47 bytes to simulate mid-write power loss.
		if err := appendFileSync(chainPath, recRaw[:47]); err != nil {
			return nil, err
		}
		return nil, ErrFaultInjected
	}
	if err := appendFileSync(chainPath, recRaw[:]); err != nil {
		return nil, err
	}
	diskDur += time.Since(tDisk2)

	if epochBoundary && s.meta.mode == crypto.ModePolicyNV {
		clear(s.epochKey[:])
		s.epochKey = nextEpochKey
		s.sealedPub = nextSealedPub
		s.sealedPriv = nextSealedPriv
	}
	s.seq = nextSeq
	s.ctr = nextCtr
	s.tipHash = rec.EntryHash

	m.DiskSyncTime = diskDur
	m.TotalTime = time.Since(t0)
	return m, nil
}

func (s *Session) buildEnvelope(
	plaintext []byte, seq, ctr uint64, checkpoint bool,
	epochKey [32]byte, sealedPub, sealedPriv []byte,
) ([]byte, crypto.ChainRecord, *SaveMetrics, error) {
	m := &SaveMetrics{Seq: seq, Ctr: ctr}

	tKey := time.Now()
	encKey, commitKey, err := crypto.DeriveSaveKeys(epochKey, s.meta.campaignID, s.meta.algID, ctr, seq)
	if err != nil {
		return nil, crypto.ChainRecord{}, nil, err
	}
	defer clear(encKey[:])
	defer clear(commitKey[:])
	m.KeyDeriveTime = time.Since(tKey)

	var flags uint8
	if checkpoint {
		flags |= crypto.FlagCheckpoint
	}
	if s.meta.mode == crypto.ModePolicyNV {
		flags |= crypto.FlagPolicyNV
	}

	tChain := time.Now()
	stateCommit := crypto.ComputeStateCommit(commitKey, plaintext)
	entryHash := crypto.ComputeChainLink(s.meta.campaignID, ctr, seq, flags, s.tipHash, stateCommit)
	sealedDigest := crypto.ComputeSealedDigest(sealedPub, sealedPriv)
	m.CommitChainTime = time.Since(tChain)

	nonce, err := crypto.NewNonce(s.meta.algID)
	if err != nil {
		return nil, crypto.ChainRecord{}, nil, err
	}

	hdr := crypto.EnvelopeHeader{
		Version:      crypto.EnvelopeVersion,
		AlgID:        s.meta.algID,
		Flags:        flags,
		CampaignID:   s.meta.campaignID,
		NVIndex:      s.meta.nvIndex,
		BaseCtr:      s.meta.baseCtr,
		EpochK:       s.meta.epochK,
		Ctr:          ctr,
		Seq:          seq,
		PrevHash:     s.tipHash,
		StateCommit:  stateCommit,
		EntryHash:    entryHash,
		SealedDigest: sealedDigest,
		Nonce:        nonce,
		PayloadLen:   uint32(len(plaintext) + 16), // Poly1305 / GCM 16B tag
	}
	aad, err := hdr.MarshalAAD()
	if err != nil {
		return nil, crypto.ChainRecord{}, nil, err
	}

	tAEAD := time.Now()
	ct, err := crypto.EncryptAEAD(s.meta.algID, encKey, nonce, plaintext, aad)
	if err != nil {
		return nil, crypto.ChainRecord{}, nil, err
	}
	m.AEADTime = time.Since(tAEAD)

	env := crypto.Envelope{
		Header:     hdr,
		SealedPub:  sealedPub,
		SealedPriv: sealedPriv,
		Ciphertext: ct,
	}
	envBytes, err := env.Marshal()
	if err != nil {
		return nil, crypto.ChainRecord{}, nil, err
	}
	m.EnvelopeBytes = len(envBytes)

	rec := crypto.ChainRecord{
		Seq:         seq,
		Ctr:         ctr,
		Flags:       flags,
		PrevHash:    s.tipHash,
		StateCommit: stateCommit,
		EntryHash:   entryHash,
	}
	return envBytes, rec, m, nil
}

// Open loads, verifies, and (if needed) crash-recovers an IronSeal campaign.
func Open(backend tpm.Backend, brokerDir, saveDir string) (*Session, []byte, *LoadMetrics, error) {
	return openInternal(backend, brokerDir, saveDir, false)
}

// Verify checks save integrity, TPM counter freshness, and chain.log without mutating disk state.
func Verify(backend tpm.Backend, brokerDir, saveDir string) (*LoadMetrics, error) {
	sess, pt, m, err := openInternal(backend, brokerDir, saveDir, true)
	if sess != nil {
		sess.Close()
	}
	clear(pt)
	return m, err
}

func openInternal(backend tpm.Backend, brokerDir, saveDir string, readOnly bool) (*Session, []byte, *LoadMetrics, error) {
	t0 := time.Now()
	meta, err := readBrokerMeta(filepath.Join(brokerDir, FileBrokerMeta))
	if err != nil {
		return nil, nil, nil, err
	}

	m := &LoadMetrics{}
	tRead := time.Now()
	ctrHW, err := backend.ReadCounter(meta.nvIndex, meta.nvAuth)
	if err != nil {
		meta.wipe()
		return nil, nil, nil, fmt.Errorf("read TPM counter: %w", err)
	}
	m.TPMReadTime = time.Since(tRead)

	currentPath := filepath.Join(saveDir, FileSaveCurrent)
	pendingPath := filepath.Join(saveDir, FileSavePending)
	chainPath := filepath.Join(saveDir, FileChainLog)

	curEnv, curAAD, curErr := loadEnvelopeFile(currentPath)
	pendEnv, pendAAD, pendErr := loadEnvelopeFile(pendingPath)

	// Path 1: Normal load if save.current matches current TPM hardware counter.
	if curErr == nil && curEnv.Header.Ctr == ctrHW {
		sp, pt, unsealDur, aeadDur, err := unsealAndDecrypt(backend, meta, curEnv, curAAD, ctrHW)
		if err != nil {
			meta.wipe()
			return nil, nil, nil, err
		}
		defer sp.Wipe()
		m.TPMUnsealTime = unsealDur
		m.AEADTime = aeadDur

		tChain := time.Now()
		healed, err := verifyAndHealChainLog(chainPath, meta, curEnv.Header, readOnly)
		if err != nil {
			meta.wipe()
			return nil, nil, nil, err
		}
		m.ChainVerifyTime = time.Since(tChain)
		m.HealedChainLog = healed

		// Remove stale uncommitted save.pending (from a crash prior to NV_Increment).
		if !readOnly && pendErr == nil {
			_ = os.Remove(pendingPath)
		}

		m.Seq = curEnv.Header.Seq
		m.Ctr = curEnv.Header.Ctr
		m.TotalTime = time.Since(t0)

		sess := &Session{
			backend:    backend,
			brokerDir:  brokerDir,
			saveDir:    saveDir,
			meta:       meta,
			epochKey:   sp.EpochKey,
			sealedPub:  curEnv.SealedPub,
			sealedPriv: curEnv.SealedPriv,
			seq:        curEnv.Header.Seq,
			ctr:        curEnv.Header.Ctr,
			tipHash:    curEnv.Header.EntryHash,
		}
		return sess, pt, m, nil
	}

	// Path 2: Crash recovery if save.pending matches current TPM hardware counter (crash after NV_Increment before rename).
	if pendErr == nil && pendEnv.Header.Ctr == ctrHW {
		sp, pt, unsealDur, aeadDur, err := unsealAndDecrypt(backend, meta, pendEnv, pendAAD, ctrHW)
		if err != nil {
			meta.wipe()
			return nil, nil, nil, err
		}
		defer sp.Wipe()
		m.TPMUnsealTime = unsealDur
		m.AEADTime = aeadDur

		// If save.current is present, ensure save.pending chains directly from save.current.
		if curErr == nil && !crypto.Equal32(pendEnv.Header.PrevHash, curEnv.Header.EntryHash) {
			meta.wipe()
			return nil, nil, nil, fmt.Errorf("%w: pending prev_hash does not chain from current", crypto.ErrChainBroken)
		}

		tChain := time.Now()
		healed, err := verifyAndHealChainLog(chainPath, meta, pendEnv.Header, readOnly)
		if err != nil {
			meta.wipe()
			return nil, nil, nil, err
		}
		m.ChainVerifyTime = time.Since(tChain)
		m.HealedChainLog = healed
		m.RecoveredFromCrash = true

		if !readOnly {
			if err := os.Rename(pendingPath, currentPath); err != nil {
				meta.wipe()
				return nil, nil, nil, fmt.Errorf("promote recovered pending save: %w", err)
			}
			if err := syncDir(saveDir); err != nil {
				meta.wipe()
				return nil, nil, nil, err
			}
		}

		m.Seq = pendEnv.Header.Seq
		m.Ctr = pendEnv.Header.Ctr
		m.TotalTime = time.Since(t0)

		sess := &Session{
			backend:    backend,
			brokerDir:  brokerDir,
			saveDir:    saveDir,
			meta:       meta,
			epochKey:   sp.EpochKey,
			sealedPub:  pendEnv.SealedPub,
			sealedPriv: pendEnv.SealedPriv,
			seq:        pendEnv.Header.Seq,
			ctr:        pendEnv.Header.Ctr,
			tipHash:    pendEnv.Header.EntryHash,
		}
		return sess, pt, m, nil
	}

	meta.wipe()
	if curErr == nil && curEnv.Header.Ctr < ctrHW {
		return nil, nil, nil, fmt.Errorf("%w (disk ctr=%d, tpm ctr=%d)", ErrRollbackDetected, curEnv.Header.Ctr, ctrHW)
	}
	if curErr == nil && curEnv.Header.Ctr > ctrHW {
		return nil, nil, nil, fmt.Errorf("%w (disk ctr=%d > tpm ctr=%d)", ErrRollbackDetected, curEnv.Header.Ctr, ctrHW)
	}
	if curErr != nil {
		return nil, nil, nil, fmt.Errorf("load save.current: %w", curErr)
	}
	return nil, nil, nil, ErrRollbackDetected
}

func unsealAndDecrypt(
	backend tpm.Backend, meta decodedBroker, env *crypto.Envelope, aad []byte, ctrHW uint64,
) (crypto.SealedPayload, []byte, time.Duration, time.Duration, error) {
	tUnseal := time.Now()
	rawSealed, err := backend.UnsealEpoch(
		meta.mode, meta.nvIndex, meta.nvName, ctrHW,
		meta.nvAuth, meta.campAuth, env.SealedPub, env.SealedPriv,
	)
	if err != nil {
		return crypto.SealedPayload{}, nil, 0, 0, fmt.Errorf("unseal epoch: %w", err)
	}
	unsealDur := time.Since(tUnseal)

	sp, err := crypto.UnmarshalSealedPayload(rawSealed)
	clear(rawSealed)
	if err != nil {
		return crypto.SealedPayload{}, nil, unsealDur, 0, err
	}

	// Cross-check TPM-authenticated metadata against broker & envelope header.
	if sp.CampaignID != meta.campaignID || env.Header.CampaignID != sp.CampaignID ||
		!crypto.Equal32(sp.GenesisHash, meta.genesisHash) ||
		sp.BaseCtr != meta.baseCtr || env.Header.BaseCtr != sp.BaseCtr ||
		sp.NVIndex != meta.nvIndex || env.Header.NVIndex != sp.NVIndex ||
		sp.EpochK != meta.epochK || env.Header.EpochK != sp.EpochK ||
		sp.AlgID != meta.algID || env.Header.AlgID != sp.AlgID ||
		sp.Mode != meta.mode {
		sp.Wipe()
		return crypto.SealedPayload{}, nil, unsealDur, 0, ErrMetaMismatch
	}

	encKey, commitKey, err := crypto.DeriveSaveKeys(sp.EpochKey, sp.CampaignID, sp.AlgID, env.Header.Ctr, env.Header.Seq)
	if err != nil {
		sp.Wipe()
		return crypto.SealedPayload{}, nil, unsealDur, 0, err
	}
	defer clear(encKey[:])
	defer clear(commitKey[:])

	tAEAD := time.Now()
	pt, err := crypto.DecryptAEAD(sp.AlgID, encKey, env.Header.Nonce, env.Ciphertext, aad)
	if err != nil {
		sp.Wipe()
		return crypto.SealedPayload{}, nil, unsealDur, 0, err
	}
	aeadDur := time.Since(tAEAD)

	// Re-verify keyed state commitment and hash chain link.
	actualCommit := crypto.ComputeStateCommit(commitKey, pt)
	if !crypto.Equal32(actualCommit, env.Header.StateCommit) {
		sp.Wipe()
		clear(pt)
		return crypto.SealedPayload{}, nil, unsealDur, aeadDur, crypto.ErrCommitMismatch
	}
	expectedHash := crypto.ComputeChainLink(
		sp.CampaignID, env.Header.Ctr, env.Header.Seq, env.Header.Flags, env.Header.PrevHash, env.Header.StateCommit,
	)
	if !crypto.Equal32(expectedHash, env.Header.EntryHash) {
		sp.Wipe()
		clear(pt)
		return crypto.SealedPayload{}, nil, unsealDur, aeadDur, crypto.ErrChainBroken
	}

	return sp, pt, unsealDur, aeadDur, nil
}

func verifyAndHealChainLog(chainPath string, meta decodedBroker, hdr crypto.EnvelopeHeader, readOnly bool) (bool, error) {
	raw, err := os.ReadFile(chainPath)
	if err != nil {
		return false, fmt.Errorf("read chain.log: %w", err)
	}
	h0, records, tornTail, err := crypto.ParseChainLog(raw)
	if err != nil {
		return false, err
	}
	if !crypto.Equal32(h0, meta.genesisHash) {
		return false, fmt.Errorf("%w: genesis H_0 mismatch", crypto.ErrChainBroken)
	}
	if err := crypto.VerifyChain(h0, meta.campaignID, meta.baseCtr, meta.epochK, records); err != nil {
		return false, err
	}

	// Case A: chain.log already up to date with hdr.Seq and no torn tail.
	if uint64(len(records)) == hdr.Seq && tornTail == 0 {
		if hdr.Seq == 0 || !crypto.Equal32(records[len(records)-1].EntryHash, hdr.EntryHash) {
			return false, fmt.Errorf("%w: chain tip does not match save entry_hash", crypto.ErrChainBroken)
		}
		return false, nil
	}

	// Case B: crash occurred before/during appending the final record (seq-1 complete records + optional torn tail).
	if uint64(len(records)) == hdr.Seq-1 {
		expectedPrev := h0
		if len(records) > 0 {
			expectedPrev = records[len(records)-1].EntryHash
		}
		if !crypto.Equal32(expectedPrev, hdr.PrevHash) {
			return false, fmt.Errorf("%w: chain tip does not match save prev_hash", crypto.ErrChainBroken)
		}
		newRec := crypto.ChainRecord{
			Seq:         hdr.Seq,
			Ctr:         hdr.Ctr,
			Flags:       hdr.Flags,
			PrevHash:    hdr.PrevHash,
			StateCommit: hdr.StateCommit,
			EntryHash:   hdr.EntryHash,
		}
		// Verify the candidate record obeys epoch cadence before healing.
		if err := crypto.VerifyChain(h0, meta.campaignID, meta.baseCtr, meta.epochK, append(records, newRec)); err != nil {
			return false, err
		}
		if !readOnly {
			cleanSize := int64(crypto.ChainLogHdrSize + len(records)*crypto.ChainRecordSize)
			if tornTail > 0 {
				if err := os.Truncate(chainPath, cleanSize); err != nil {
					return false, fmt.Errorf("truncate torn chain.log tail: %w", err)
				}
			}
			recRaw := newRec.Marshal()
			if err := appendFileSync(chainPath, recRaw[:]); err != nil {
				return false, err
			}
		}
		return true, nil
	}

	return false, fmt.Errorf("%w: chain length %d incompatible with save seq %d (torn=%d)", crypto.ErrChainBroken, len(records), hdr.Seq, tornTail)
}

func loadEnvelopeFile(path string) (*crypto.Envelope, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return crypto.UnmarshalEnvelope(raw)
}

func mixRand32(backend tpm.Backend) ([32]byte, error) {
	tpmRand, err := backend.GetRandom(32)
	if err != nil {
		return [32]byte{}, err
	}
	defer clear(tpmRand)
	return crypto.MixEntropy(tpmRand)
}

// mixRandAuth32 generates a 32-byte zero-free auth secret (~255.8 bits entropy),
// avoiding both TPM 2.0 trailing-zero stripping and go-tpm v0.9.8's hmacKeyFromAuthValue bug.
func mixRandAuth32(backend tpm.Backend) ([32]byte, error) {
	var out [32]byte
	for filled := 0; filled < 32; {
		raw, err := mixRand32(backend)
		if err != nil {
			return [32]byte{}, err
		}
		for _, b := range raw {
			if b != 0 {
				out[filled] = b
				filled++
				if filled == 32 {
					break
				}
			}
		}
		clear(raw[:])
	}
	return out, nil
}

func writeBrokerMeta(path string, d decodedBroker) error {
	m := BrokerMeta{
		CampaignID:  hex.EncodeToString(d.campaignID[:]),
		NVIndex:     d.nvIndex,
		NVName:      hex.EncodeToString(d.nvName),
		NVPublic:    hex.EncodeToString(d.nvPublic),
		BaseCtr:     d.baseCtr,
		EpochK:      d.epochK,
		AlgID:       d.algID,
		Mode:        d.mode,
		GenesisHash: hex.EncodeToString(d.genesisHash[:]),
		NVAuth:      hex.EncodeToString(d.nvAuth),
		CampAuth:    hex.EncodeToString(d.campAuth),
		AKAuth:      hex.EncodeToString(d.akAuth),
		AKPub:       hex.EncodeToString(d.akPub),
		AKPriv:      hex.EncodeToString(d.akPriv),
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw, 0o600)
}

func readBrokerMeta(path string) (decodedBroker, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return decodedBroker{}, fmt.Errorf("read broker.json: %w", err)
	}
	var m BrokerMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return decodedBroker{}, fmt.Errorf("decode broker.json: %w", err)
	}
	var d decodedBroker
	d.nvIndex = m.NVIndex
	d.baseCtr = m.BaseCtr
	d.epochK = m.EpochK
	d.algID = m.AlgID
	d.mode = m.Mode

	cid, err := hex.DecodeString(m.CampaignID)
	if err != nil || len(cid) != 16 {
		return decodedBroker{}, fmt.Errorf("invalid campaign_id in broker.json")
	}
	copy(d.campaignID[:], cid)
	h0, err := hex.DecodeString(m.GenesisHash)
	if err != nil || len(h0) != 32 {
		return decodedBroker{}, fmt.Errorf("invalid genesis_hash in broker.json")
	}
	copy(d.genesisHash[:], h0)
	if d.nvName, err = hex.DecodeString(m.NVName); err != nil {
		return decodedBroker{}, err
	}
	if d.nvPublic, err = hex.DecodeString(m.NVPublic); err != nil {
		return decodedBroker{}, err
	}
	if d.nvAuth, err = hex.DecodeString(m.NVAuth); err != nil {
		return decodedBroker{}, err
	}
	if d.campAuth, err = hex.DecodeString(m.CampAuth); err != nil {
		return decodedBroker{}, err
	}
	if d.akAuth, err = hex.DecodeString(m.AKAuth); err != nil {
		return decodedBroker{}, err
	}
	if d.akPub, err = hex.DecodeString(m.AKPub); err != nil {
		return decodedBroker{}, err
	}
	if d.akPriv, err = hex.DecodeString(m.AKPriv); err != nil {
		return decodedBroker{}, err
	}
	return d, nil
}

func writeFileAtomic(target string, data []byte, perm os.FileMode) error {
	return writeFileAtomicNamed(target+".tmp", target, data, perm)
}

func writeFileAtomicNamed(tmpPath, target string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return syncDir(filepath.Dir(target))
}

func appendFileSync(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
