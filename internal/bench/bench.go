package bench

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/Darsua/ironseal/internal/crypto"
	"github.com/Darsua/ironseal/internal/game"
	"github.com/Darsua/ironseal/internal/store"
	"github.com/Darsua/ironseal/internal/tpm"
)

type Stats struct {
	N      int     `json:"n"`
	MeanMs float64 `json:"mean_ms"`
	StdMs  float64 `json:"std_ms"`
	P50Ms  float64 `json:"p50_ms"`
	P95Ms  float64 `json:"p95_ms"`
	P99Ms  float64 `json:"p99_ms"`
	MinMs  float64 `json:"min_ms"`
	MaxMs  float64 `json:"max_ms"`
}

func calcStats(samples []time.Duration) Stats {
	n := len(samples)
	if n == 0 {
		return Stats{}
	}
	ms := make([]float64, n)
	var sum float64
	for i, d := range samples {
		v := float64(d.Nanoseconds()) / 1e6
		ms[i] = v
		sum += v
	}
	slices.Sort(ms)
	mean := sum / float64(n)
	var varSum float64
	for _, v := range ms {
		diff := v - mean
		varSum += diff * diff
	}
	std := math.Sqrt(varSum / float64(n))
	pct := func(p float64) float64 {
		idx := int(math.Ceil(p*float64(n))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= n {
			idx = n - 1
		}
		return ms[idx]
	}
	return Stats{
		N:      n,
		MeanMs: round4(mean),
		StdMs:  round4(std),
		P50Ms:  round4(pct(0.50)),
		P95Ms:  round4(pct(0.95)),
		P99Ms:  round4(pct(0.99)),
		MinMs:  round4(ms[0]),
		MaxMs:  round4(ms[n-1]),
	}
}

func round4(v float64) float64 { return math.Round(v*1e4) / 1e4 }

// E1: Security Verification Matrix
type E1Row struct {
	CaseID      string `json:"case_id"`
	Attack      string `json:"attack"`
	ModeA       string `json:"mode_a_software"`
	ModeB       string `json:"mode_b_policynv"`
	Notes       string `json:"notes"`
}

// E2: Payload-size microbenchmark breakdown
type E2Row struct {
	Alg            string `json:"alg"`
	Mode           string `json:"mode"`
	PayloadBytes   int    `json:"payload_bytes"`
	EnvelopeBytes  int    `json:"envelope_bytes"`
	OverheadBytes  int    `json:"overhead_bytes"`
	SaveTotal      Stats  `json:"save_total"`
	SaveKeyDerive  Stats  `json:"save_key_derive"`
	SaveCommit     Stats  `json:"save_commit_chain"`
	SaveAEAD       Stats  `json:"save_aead"`
	SaveTPMSeal    Stats  `json:"save_tpm_seal"`
	SaveTPMInc     Stats  `json:"save_tpm_increment"`
	SaveDiskSync   Stats  `json:"save_disk_sync"`
	LoadTotal      Stats  `json:"load_total"`
	LoadTPMRead    Stats  `json:"load_tpm_read"`
	LoadTPMUnseal  Stats  `json:"load_tpm_unseal"`
	LoadAEAD       Stats  `json:"load_aead"`
	LoadChainVerif Stats  `json:"load_chain_verify"`
}

// E3: swtpm vs Hardware TPM primitive latency comparison
type E3Row struct {
	Backend     string `json:"backend"`
	NVRead      Stats  `json:"nv_read"`
	NVIncrement Stats  `json:"nv_increment"`
	SealPolicy  Stats  `json:"seal_policynv"`
	UnsealPol   Stats  `json:"unseal_policynv"`
	NVCertify   Stats  `json:"nv_certify"`
}

// E4: Epoch cadence trade-off over 200 turns
type E4Row struct {
	Mode              string  `json:"mode"`
	EpochK            uint32  `json:"epoch_k"`
	Turns             int     `json:"turns"`
	NVWritesUsed      int     `json:"nv_writes_used"`
	MaxRollbackWindow int     `json:"max_rollback_window"`
	CumulativeSaveMs  float64 `json:"cumulative_save_ms"`
	AvgSaveMs         float64 `json:"avg_save_ms"`
	P95SaveMs         float64 `json:"p95_save_ms"`
	ProjectedCampaignsAt100k int `json:"projected_200turn_campaigns_per_100k_nv"`
}

// E5: Baseline comparison
type E5Row struct {
	Config          string `json:"config"`
	Confidentiality bool   `json:"confidentiality"`
	Integrity       bool   `json:"integrity"`
	RollbackResist  string `json:"rollback_resistance"`
	CrashSafe       bool   `json:"crash_safe"`
	SaveLatency     Stats  `json:"save_latency"`
	LoadLatency     Stats  `json:"load_latency"`
	EnvelopeBytes   int    `json:"envelope_bytes"`
}

type SuiteReport struct {
	Timestamp string  `json:"timestamp"`
	Host      string  `json:"host"`
	E1        []E1Row `json:"e1_security_matrix,omitempty"`
	E2        []E2Row `json:"e2_payload_breakdown,omitempty"`
	E3        []E3Row `json:"e3_tpm_comparison,omitempty"`
	E4        []E4Row `json:"e4_epoch_tradeoff,omitempty"`
	E5        []E5Row `json:"e5_baselines,omitempty"`
}

func RunE1SecurityMatrix() ([]E1Row, error) {
	var rows []E1Row
	tmp, err := os.MkdirTemp("", "ironseal-e1-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)

	runMode := func(sub string, mode uint8) (rollbackOK, patchedBypassBlocked, tamperOK, spliceOK, chainOK, crashOK bool, err error) {
		dir := filepath.Join(tmp, sub)
		inst, err := tpm.StartSWTPM(filepath.Join(dir, "swtpm"))
		if err != nil {
			return false, false, false, false, false, false, err
		}
		defer inst.Stop()
		b, err := tpm.OpenSWTPMSocket(inst.ServerSock)
		if err != nil {
			return false, false, false, false, false, false, err
		}
		defer b.Close()

		bDir := filepath.Join(dir, "broker")
		sDir := filepath.Join(dir, "saves")
		sess, _, err := store.Init(b, store.InitConfig{
			BrokerDir: bDir, SaveDir: sDir, NVIndex: 0x01800100, EpochK: 1, AlgID: crypto.AlgXChaCha20Poly1305, Mode: mode,
		}, []byte("turn-1"))
		if err != nil {
			return false, false, false, false, false, false, err
		}
		defer sess.Close()

		if _, err := sess.Save([]byte("turn-2"), false); err != nil {
			return false, false, false, false, false, false, err
		}
		t2Save, _ := os.ReadFile(filepath.Join(sDir, store.FileSaveCurrent))
		t2Log, _ := os.ReadFile(filepath.Join(sDir, store.FileChainLog))

		if _, err := sess.Save([]byte("turn-3"), false); err != nil {
			return false, false, false, false, false, false, err
		}
		t3Save, _ := os.ReadFile(filepath.Join(sDir, store.FileSaveCurrent))
		t3Log, _ := os.ReadFile(filepath.Join(sDir, store.FileChainLog))

		// 1. Standard rollback
		_ = os.WriteFile(filepath.Join(sDir, store.FileSaveCurrent), t2Save, 0o644)
		_ = os.WriteFile(filepath.Join(sDir, store.FileChainLog), t2Log, 0o644)
		_, _, _, rErr := store.Open(b, bDir, sDir)
		rollbackOK = errors.Is(rErr, store.ErrRollbackDetected)

		// 2. Patched verifier bypassing software `hdr.Ctr != ctrHW` check (attempts direct TPM Unseal of stale blob while NV advanced).
		env2, _, _ := crypto.UnmarshalEnvelope(t2Save)
		pAuth := bytes.Repeat([]byte{0x44}, 32)
		nvAuth := bytes.Repeat([]byte{0x33}, 32)
		const probeIdx uint32 = 0x01800101
		c0, n0, _, err := b.DefineCounter(probeIdx, nvAuth)
		if err != nil {
			return false, false, false, false, false, false, err
		}
		pPub, pPriv, err := b.SealEpoch(mode, probeIdx, n0, c0, pAuth, bytes.Repeat([]byte{0x99}, crypto.SealedPayloadSize))
		if err != nil {
			return false, false, false, false, false, false, err
		}
		_ = b.IncrementCounter(probeIdx, nvAuth) // NV moves c0 -> c0+1
		_, unsealStaleErr := b.UnsealEpoch(mode, probeIdx, n0, c0, nvAuth, pAuth, pPub, pPriv)
		patchedBypassBlocked = (unsealStaleErr != nil)

		// 3. Ciphertext tamper
		badCT := append([]byte(nil), t3Save...)
		badCT[len(badCT)-1] ^= 1
		_ = os.WriteFile(filepath.Join(sDir, store.FileSaveCurrent), badCT, 0o644)
		_ = os.WriteFile(filepath.Join(sDir, store.FileChainLog), t3Log, 0o644)
		_, _, _, tErr := store.Open(b, bDir, sDir)
		tamperOK = errors.Is(tErr, crypto.ErrDecryptFailed)

		// 4. Cross-version header/ciphertext splice
		env3, _, _ := crypto.UnmarshalEnvelope(t3Save)
		spliced := *env3
		spliced.Ciphertext = env2.Ciphertext
		spRaw, _ := spliced.Marshal()
		_ = os.WriteFile(filepath.Join(sDir, store.FileSaveCurrent), spRaw, 0o644)
		_, _, _, spErr := store.Open(b, bDir, sDir)
		spliceOK = (spErr != nil)

		// 5. Chain truncation
		_ = os.WriteFile(filepath.Join(sDir, store.FileSaveCurrent), t3Save, 0o644)
		_ = os.WriteFile(filepath.Join(sDir, store.FileChainLog), t3Log[:crypto.ChainLogHdrSize+crypto.ChainRecordSize], 0o644)
		_, _, _, cErr := store.Open(b, bDir, sDir)
		chainOK = errors.Is(cErr, crypto.ErrChainBroken)

		// 6. Crash recovery after NV_Increment before rename
		_ = os.WriteFile(filepath.Join(sDir, store.FileChainLog), t3Log, 0o644)
		sess.Fault = store.FaultAfterNVIncrementBeforeRename
		_, _ = sess.Save([]byte("turn-4-crash"), false)
		sess.Fault = store.FaultNone
		recSess, recPT, lm, recErr := store.Open(b, bDir, sDir)
		if recSess != nil {
			recSess.Close()
		}
		crashOK = (recErr == nil && lm.RecoveredFromCrash && string(recPT) == "turn-4-crash")
		return rollbackOK, patchedBypassBlocked, tamperOK, spliceOK, chainOK, crashOK, nil
	}

	rbA, patchA, tmpA, splA, chA, crA, err := runMode("mode-a", crypto.ModeSoftware)
	if err != nil {
		return nil, err
	}
	rbB, patchB, tmpB, splB, chB, crB, err := runMode("mode-b", crypto.ModePolicyNV)
	if err != nil {
		return nil, err
	}

	// Hardware lifecycle tests (maxCount & TPM2_Clear & NVCertify)
	inst, err := tpm.StartSWTPM(filepath.Join(tmp, "lifecycle"))
	if err != nil {
		return nil, err
	}
	defer inst.Stop()
	b, err := tpm.OpenSWTPMSocket(inst.ServerSock)
	if err != nil {
		return nil, err
	}
	defer b.Close()
	nvAuth := bytes.Repeat([]byte{0x21}, 32)
	c1, _, _, err := b.DefineCounter(0x01800110, nvAuth)
	if err != nil {
		return nil, err
	}
	_ = b.IncrementCounter(0x01800110, nvAuth)
	_ = b.UndefineCounter(0x01800110)
	cAfter, _, _, err := b.DefineCounter(0x01800110, nvAuth)
	maxCountOK := (err == nil && cAfter > c1+1)

	nAfter, _, _ := b.ReadNVPublic(0x01800110)
	sPub, sPriv, _ := b.SealEpoch(crypto.ModePolicyNV, 0x01800110, nAfter, cAfter, nvAuth, bytes.Repeat([]byte{0x55}, crypto.SealedPayloadSize))
	_ = b.ClearTPM()
	cPost, nPost, _, _ := b.DefineCounter(0x01800110, nvAuth)
	_, clearErr := b.UnsealEpoch(crypto.ModePolicyNV, 0x01800110, nPost, cPost, nvAuth, nvAuth, sPub, sPriv)
	clearDestroyedOK := (clearErr != nil)

	// NVCertify + replay nonce check
	akPub, akPriv, _ := b.CreateRestrictedAK(nvAuth)
	nCert, nCertPub, _ := b.ReadNVPublic(0x01800110)
	var tip, nonce1, nonce2 [32]byte
	tip[0], nonce1[0], nonce2[0] = 1, 2, 3
	qd1 := crypto.ComputeCertQualifyingData(tip, nonce1)
	qd2 := crypto.ComputeCertQualifyingData(tip, nonce2)
	att, sig, err := b.CertifyNV(0x01800110, nCert, nvAuth, akPub, akPriv, nvAuth, qd1)
	certOK := (err == nil &&
		tpm.VerifyNVCert(akPub, nCertPub, att, sig, qd1, cPost) == nil &&
		tpm.VerifyNVCert(akPub, nCertPub, att, sig, qd2, cPost) != nil)

	fmtRes := func(ok bool, pos, neg string) string {
		if ok {
			return pos
		}
		return neg
	}
	rows = append(rows,
		E1Row{"A1", "Filesystem Rollback (K=1)", fmtRes(rbA, "BLOCKED", "BYPASSED"), fmtRes(rbB, "BLOCKED", "BYPASSED"), "Save copy-paste restore detected via TPM counter"},
		E1Row{"A2", "Patched Binary Bypassing SW Check", fmtRes(patchA, "BLOCKED", "VULNERABLE"), fmtRes(patchB, "BLOCKED (TPM HW)", "VULNERABLE"), "PolicyNV rejects stale unseal inside TPM silicon"},
		E1Row{"A3", "Ciphertext / AAD Bit-Flip", fmtRes(tmpA, "BLOCKED", "BYPASSED"), fmtRes(tmpB, "BLOCKED", "BYPASSED"), "Poly1305/GHASH authentication tag rejects tamper"},
		E1Row{"A4", "Cross-Version Header/Body Splice", fmtRes(splA, "BLOCKED", "BYPASSED"), fmtRes(splB, "BLOCKED", "BYPASSED"), "AAD + per-save HKDF key binds header to ciphertext"},
		E1Row{"A5", "Hash-Chain Truncation / Edit", fmtRes(chA, "BLOCKED", "BYPASSED"), fmtRes(chB, "BLOCKED", "BYPASSED"), "Genesis H_0 + SHA-256 chain rejects history edits"},
		E1Row{"A6", "Crash Between NV_Increment & Rename", fmtRes(crA, "RECOVERED", "FAILED"), fmtRes(crB, "RECOVERED", "FAILED"), "Write-ahead save.pending promotes with 0 false lockouts"},
		E1Row{"A7", "Owner NV_Undefine + Redefine Reset", fmtRes(maxCountOK, "BLOCKED (maxCount)", "BYPASSED"), fmtRes(maxCountOK, "BLOCKED (maxCount)", "BYPASSED"), "TPM 2.0 maxCount strictly increases across redefine"},
		E1Row{"A8", "TPM2_Clear Counter Wipe", fmtRes(clearDestroyedOK, "KEY DESTROYED", "BYPASSED"), fmtRes(clearDestroyedOK, "KEY DESTROYED", "BYPASSED"), "SPS rotation invalidates SRK; old saves unrecoverable"},
		E1Row{"A9", "NV_Certify + Challenge Nonce Replay", fmtRes(certOK, "VERIFIED / REPLAY BLOCKED", "FAILED"), fmtRes(certOK, "VERIFIED / REPLAY BLOCKED", "FAILED"), "Restricted AK + TPMS_NV_PUBLIC + nonce freshness"},
	)
	return rows, nil
}

func RunE2PayloadBreakdown(iters int) ([]E2Row, error) {
	if iters <= 0 {
		iters = 40
	}
	payloadSizes := []int{4 << 10, 64 << 10, 512 << 10, 1 << 20, 4 << 20}
	algs := []uint8{crypto.AlgXChaCha20Poly1305, crypto.AlgAES256GCM}
	modes := []uint8{crypto.ModePolicyNV, crypto.ModeSoftware}

	tmp, err := os.MkdirTemp("", "ironseal-e2-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)

	inst, err := tpm.StartSWTPM(filepath.Join(tmp, "swtpm"))
	if err != nil {
		return nil, err
	}
	defer inst.Stop()
	b, err := tpm.OpenSWTPMSocket(inst.ServerSock)
	if err != nil {
		return nil, err
	}
	defer b.Close()

	var rows []E2Row
	var nvIdx uint32 = 0x01800200

	for _, mode := range modes {
		for _, alg := range algs {
			for _, sz := range payloadSizes {
				// Mode A only needs 64KB + 1MB comparison or all sizes? Run all sizes for PolicyNV, and 64KB+1MB for Software to keep runtime crisp (<20s).
				if mode == crypto.ModeSoftware && sz != 64<<10 && sz != 1<<20 {
					continue
				}
				nvIdx++
				runDir := filepath.Join(tmp, fmt.Sprintf("m%d_a%d_s%d", mode, alg, sz))
				bDir := filepath.Join(runDir, "broker")
				sDir := filepath.Join(runDir, "saves")

				gs := game.NewState("bench-e2", 42, sz)
				initBytes, _ := gs.Marshal()
				sess, _, err := store.Init(b, store.InitConfig{
					BrokerDir: bDir, SaveDir: sDir, NVIndex: nvIdx, EpochK: 1, AlgID: alg, Mode: mode,
				}, initBytes)
				if err != nil {
					return nil, err
				}

				// Warmup 3 saves
				for w := 0; w < 3; w++ {
					gs.Step(sz)
					pt, _ := gs.Marshal()
					if _, err := sess.Save(pt, false); err != nil {
						sess.Close()
						return nil, err
					}
				}

				var (
					saveTotal, saveKey, saveCom, saveAEAD, saveSeal, saveInc, saveDisk []time.Duration
					loadTotal, loadRead, loadUnseal, loadAEAD, loadChain               []time.Duration
					envBytes, ptBytes                                                  int
				)

				for i := 0; i < iters; i++ {
					gs.Step(sz)
					pt, _ := gs.Marshal()
					ptBytes = len(pt)
					sm, err := sess.Save(pt, false)
					if err != nil {
						sess.Close()
						return nil, err
					}
					envBytes = sm.EnvelopeBytes
					saveTotal = append(saveTotal, sm.TotalTime)
					saveKey = append(saveKey, sm.KeyDeriveTime)
					saveCom = append(saveCom, sm.CommitChainTime)
					saveAEAD = append(saveAEAD, sm.AEADTime)
					saveSeal = append(saveSeal, sm.TPMSealTime)
					saveInc = append(saveInc, sm.TPMIncrementTime)
					saveDisk = append(saveDisk, sm.DiskSyncTime)

					if i < min(iters, 20) {
						lm, err := store.Verify(b, bDir, sDir)
						if err != nil {
							sess.Close()
							return nil, err
						}
						loadTotal = append(loadTotal, lm.TotalTime)
						loadRead = append(loadRead, lm.TPMReadTime)
						loadUnseal = append(loadUnseal, lm.TPMUnsealTime)
						loadAEAD = append(loadAEAD, lm.AEADTime)
						loadChain = append(loadChain, lm.ChainVerifyTime)
					}
				}

				sess.Close()
				_ = b.UndefineCounter(nvIdx)

				rows = append(rows, E2Row{
					Alg:            crypto.AlgName(alg),
					Mode:           crypto.ModeName(mode),
					PayloadBytes:   ptBytes,
					EnvelopeBytes:  envBytes,
					OverheadBytes:  envBytes - ptBytes,
					SaveTotal:      calcStats(saveTotal),
					SaveKeyDerive:  calcStats(saveKey),
					SaveCommit:     calcStats(saveCom),
					SaveAEAD:       calcStats(saveAEAD),
					SaveTPMSeal:    calcStats(saveSeal),
					SaveTPMInc:     calcStats(saveInc),
					SaveDiskSync:   calcStats(saveDisk),
					LoadTotal:      calcStats(loadTotal),
					LoadTPMRead:    calcStats(loadRead),
					LoadTPMUnseal:  calcStats(loadUnseal),
					LoadAEAD:       calcStats(loadAEAD),
					LoadChainVerif: calcStats(loadChain),
				})
			}
		}
	}
	return rows, nil
}

func RunE3TPMComparison(swIters, hwIters int, allowHW bool, hwDev string) ([]E3Row, error) {
	if swIters <= 0 {
		swIters = 100
	}
	if hwIters <= 0 || hwIters > 50 {
		hwIters = 50 // cap hardware NV writes to protect fTPM NV endurance
	}

	benchBackend := func(b tpm.Backend, nvIdx uint32, n int) (E3Row, error) {
		nvAuth := bytes.Repeat([]byte{0x51}, 32)
		campAuth := bytes.Repeat([]byte{0x62}, 32)
		akAuth := bytes.Repeat([]byte{0x73}, 32)

		free, err := b.IsNVIndexFree(nvIdx)
		if err != nil {
			return E3Row{}, err
		}
		if !free {
			return E3Row{}, fmt.Errorf("NV index 0x%08x already occupied on %s", nvIdx, b.Name())
		}

		ctr, nvName, _, err := b.DefineCounter(nvIdx, nvAuth)
		if err != nil {
			return E3Row{}, err
		}
		defer b.UndefineCounter(nvIdx)

		akPub, akPriv, err := b.CreateRestrictedAK(akAuth)
		if err != nil {
			return E3Row{}, err
		}

		payload := bytes.Repeat([]byte{0x33}, crypto.SealedPayloadSize)
		var qd [32]byte
		var reads, incs, seals, unseals, certs []time.Duration

		for i := 0; i < n; i++ {
			nextCtr := ctr + 1

			t0 := time.Now()
			pub, priv, err := b.SealEpoch(crypto.ModePolicyNV, nvIdx, nvName, nextCtr, campAuth, payload)
			if err != nil {
				return E3Row{}, err
			}
			seals = append(seals, time.Since(t0))

			t1 := time.Now()
			if err := b.IncrementCounter(nvIdx, nvAuth); err != nil {
				return E3Row{}, err
			}
			incs = append(incs, time.Since(t1))
			ctr = nextCtr

			t2 := time.Now()
			if _, err := b.ReadCounter(nvIdx, nvAuth); err != nil {
				return E3Row{}, err
			}
			reads = append(reads, time.Since(t2))

			t3 := time.Now()
			if _, err := b.UnsealEpoch(crypto.ModePolicyNV, nvIdx, nvName, ctr, nvAuth, campAuth, pub, priv); err != nil {
				return E3Row{}, err
			}
			unseals = append(unseals, time.Since(t3))

			if i < min(n, 20) {
				binary.BigEndian.PutUint64(qd[:8], ctr)
				t4 := time.Now()
				if _, _, err := b.CertifyNV(nvIdx, nvName, nvAuth, akPub, akPriv, akAuth, qd); err != nil {
					return E3Row{}, err
				}
				certs = append(certs, time.Since(t4))
			}
		}

		return E3Row{
			Backend:     b.Name(),
			NVRead:      calcStats(reads),
			NVIncrement: calcStats(incs),
			SealPolicy:  calcStats(seals),
			UnsealPol:   calcStats(unseals),
			NVCertify:   calcStats(certs),
		}, nil
	}

	var rows []E3Row
	tmp, err := os.MkdirTemp("", "ironseal-e3-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)

	inst, err := tpm.StartSWTPM(filepath.Join(tmp, "swtpm"))
	if err != nil {
		return nil, err
	}
	defer inst.Stop()
	swb, err := tpm.OpenSWTPMSocket(inst.ServerSock)
	if err != nil {
		return nil, err
	}
	defer swb.Close()

	swRow, err := benchBackend(swb, 0x01800300, swIters)
	if err != nil {
		return nil, err
	}
	rows = append(rows, swRow)

	if allowHW {
		hwb, err := tpm.OpenHardwareTPM(hwDev)
		if err != nil {
			return rows, fmt.Errorf("open hw tpm: %w", err)
		}
		defer hwb.Close()
		hwRow, err := benchBackend(hwb, 0x01807F01, hwIters)
		if err != nil {
			return rows, err
		}
		rows = append(rows, hwRow)
	}
	return rows, nil
}

func RunE4EpochTradeoff(turns int) ([]E4Row, error) {
	if turns <= 0 {
		turns = 200
	}
	ks := []uint32{1, 5, 10, 25}
	modes := []uint8{crypto.ModePolicyNV, crypto.ModeSoftware}
	const payloadSz = 64 << 10

	tmp, err := os.MkdirTemp("", "ironseal-e4-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)

	inst, err := tpm.StartSWTPM(filepath.Join(tmp, "swtpm"))
	if err != nil {
		return nil, err
	}
	defer inst.Stop()
	b, err := tpm.OpenSWTPMSocket(inst.ServerSock)
	if err != nil {
		return nil, err
	}
	defer b.Close()

	var rows []E4Row
	var nvIdx uint32 = 0x01800400

	for _, mode := range modes {
		for _, k := range ks {
			nvIdx++
			dir := filepath.Join(tmp, fmt.Sprintf("m%d_k%d", mode, k))
			gs := game.NewState("e4-campaign", 99, payloadSz)
			pt0, _ := gs.Marshal()
			sess, _, err := store.Init(b, store.InitConfig{
				BrokerDir: filepath.Join(dir, "broker"),
				SaveDir:   filepath.Join(dir, "saves"),
				NVIndex:   nvIdx,
				EpochK:    k,
				AlgID:     crypto.AlgXChaCha20Poly1305,
				Mode:      mode,
			}, pt0)
			if err != nil {
				return nil, err
			}

			nvWrites := 1 // initial counter write
			var durs []time.Duration
			var sum time.Duration
			for t := 2; t <= turns; t++ {
				gs.Step(payloadSz)
				pt, _ := gs.Marshal()
				sm, err := sess.Save(pt, false)
				if err != nil {
					sess.Close()
					return nil, err
				}
				if sm.EpochIncremented {
					nvWrites++
				}
				durs = append(durs, sm.TotalTime)
				sum += sm.TotalTime
			}
			sess.Close()
			_ = b.UndefineCounter(nvIdx)

			st := calcStats(durs)
			rows = append(rows, E4Row{
				Mode:                     crypto.ModeName(mode),
				EpochK:                   k,
				Turns:                    turns,
				NVWritesUsed:             nvWrites,
				MaxRollbackWindow:        int(k - 1),
				CumulativeSaveMs:         round4(float64(sum.Nanoseconds()) / 1e6),
				AvgSaveMs:                st.MeanMs,
				P95SaveMs:                st.P95Ms,
				ProjectedCampaignsAt100k: 100000 / nvWrites,
			})
		}
	}
	return rows, nil
}

func RunE5Baselines(iters int) ([]E5Row, error) {
	if iters <= 0 {
		iters = 50
	}
	const payloadSz = 64 << 10

	tmp, err := os.MkdirTemp("", "ironseal-e5-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)

	var rows []E5Row

	// 1. Plaintext atomic file save
	{
		dir := filepath.Join(tmp, "plaintext")
		_ = os.MkdirAll(dir, 0o755)
		gs := game.NewState("plain", 1, payloadSz)
		var saves, loads []time.Duration
		var sz int
		target := filepath.Join(dir, "save.json")
		for i := 0; i < iters; i++ {
			gs.Step(payloadSz)
			pt, _ := gs.Marshal()
			sz = len(pt)
			t0 := time.Now()
			tmpFile := target + ".tmp"
			f, _ := os.OpenFile(tmpFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			_, _ = f.Write(pt)
			_ = f.Sync()
			_ = f.Close()
			_ = os.Rename(tmpFile, target)
			saves = append(saves, time.Since(t0))

			t1 := time.Now()
			_, _ = os.ReadFile(target)
			loads = append(loads, time.Since(t1))
		}
		rows = append(rows, E5Row{
			Config: "plaintext", Confidentiality: false, Integrity: false,
			RollbackResist: "None", CrashSafe: true,
			SaveLatency: calcStats(saves), LoadLatency: calcStats(loads), EnvelopeBytes: sz,
		})
	}

	// 2. AEAD-only (XChaCha20-Poly1305)
	{
		dir := filepath.Join(tmp, "aead")
		_ = os.MkdirAll(dir, 0o755)
		var key [32]byte
		key[0] = 0xAA
		gs := game.NewState("aead", 2, payloadSz)
		var saves, loads []time.Duration
		var sz int
		target := filepath.Join(dir, "save.bin")
		for i := 0; i < iters; i++ {
			gs.Step(payloadSz)
			pt, _ := gs.Marshal()
			t0 := time.Now()
			nonce, _ := crypto.NewNonce(crypto.AlgXChaCha20Poly1305)
			ct, _ := crypto.EncryptAEAD(crypto.AlgXChaCha20Poly1305, key, nonce, pt, nil)
			blob := append(nonce, ct...)
			sz = len(blob)
			tmpFile := target + ".tmp"
			f, _ := os.OpenFile(tmpFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			_, _ = f.Write(blob)
			_ = f.Sync()
			_ = f.Close()
			_ = os.Rename(tmpFile, target)
			saves = append(saves, time.Since(t0))

			t1 := time.Now()
			raw, _ := os.ReadFile(target)
			_, _ = crypto.DecryptAEAD(crypto.AlgXChaCha20Poly1305, key, raw[:24], raw[24:], nil)
			loads = append(loads, time.Since(t1))
		}
		rows = append(rows, E5Row{
			Config: "aead_only", Confidentiality: true, Integrity: true,
			RollbackResist: "None (replayable)", CrashSafe: true,
			SaveLatency: calcStats(saves), LoadLatency: calcStats(loads), EnvelopeBytes: sz,
		})
	}

	// 3. AEAD + Hash Chain (Mock non-TPM backend)
	{
		mock := tpm.NewMockBackend()
		dir := filepath.Join(tmp, "aead_chain_disk")
		gs := game.NewState("mock", 3, payloadSz)
		pt0, _ := gs.Marshal()
		sess, _, err := store.Init(mock, store.InitConfig{
			BrokerDir: filepath.Join(dir, "broker"), SaveDir: filepath.Join(dir, "saves"),
			NVIndex: 0x01800501, EpochK: 1, AlgID: crypto.AlgXChaCha20Poly1305, Mode: crypto.ModeSoftware,
		}, pt0)
		if err != nil {
			return nil, err
		}
		var saves, loads []time.Duration
		var sz int
		for i := 0; i < iters; i++ {
			gs.Step(payloadSz)
			pt, _ := gs.Marshal()
			sm, err := sess.Save(pt, false)
			if err != nil {
				sess.Close()
				return nil, fmt.Errorf("e5 mock save: %w", err)
			}
			sz = sm.EnvelopeBytes
			saves = append(saves, sm.TotalTime)
			if i < 20 {
				lm, err := store.Verify(mock, filepath.Join(dir, "broker"), filepath.Join(dir, "saves"))
				if err != nil {
					sess.Close()
					return nil, fmt.Errorf("e5 mock verify: %w", err)
				}
				loads = append(loads, lm.TotalTime)
			}
		}
		sess.Close()
		rows = append(rows, E5Row{
			Config: "aead_chain_disk", Confidentiality: true, Integrity: true,
			RollbackResist: "Partial (disk rollbackable)", CrashSafe: true,
			SaveLatency: calcStats(saves), LoadLatency: calcStats(loads), EnvelopeBytes: sz,
		})
	}

	// 4–6. IronSeal on swtpm: Mode A (K=1), Mode B (K=1), Mode B (K=10)
	inst, err := tpm.StartSWTPM(filepath.Join(tmp, "swtpm"))
	if err != nil {
		return nil, err
	}
	defer inst.Stop()
	b, err := tpm.OpenSWTPMSocket(inst.ServerSock)
	if err != nil {
		return nil, err
	}
	defer b.Close()

	ironConfigs := []struct {
		name   string
		mode   uint8
		k      uint32
		rbDesc string
		nvIdx  uint32
	}{
		{"ironseal_mode_a_k1", crypto.ModeSoftware, 1, "Strict (SW-checked TPM)", 0x01800510},
		{"ironseal_mode_b_k1", crypto.ModePolicyNV, 1, "Strict (HW PolicyNV)", 0x01800511},
		{"ironseal_mode_b_k10", crypto.ModePolicyNV, 10, "Bounded (<=9 turns, HW PolicyNV)", 0x01800512},
	}

	for _, ic := range ironConfigs {
		dir := filepath.Join(tmp, ic.name)
		gs := game.NewState(ic.name, 4, payloadSz)
		pt0, _ := gs.Marshal()
		sess, _, err := store.Init(b, store.InitConfig{
			BrokerDir: filepath.Join(dir, "broker"), SaveDir: filepath.Join(dir, "saves"),
			NVIndex: ic.nvIdx, EpochK: ic.k, AlgID: crypto.AlgXChaCha20Poly1305, Mode: ic.mode,
		}, pt0)
		if err != nil {
			return nil, err
		}
		var saves, loads []time.Duration
		var sz int
		for i := 0; i < iters; i++ {
			gs.Step(payloadSz)
			pt, _ := gs.Marshal()
			sm, err := sess.Save(pt, false)
			if err != nil {
				sess.Close()
				return nil, err
			}
			sz = sm.EnvelopeBytes
			saves = append(saves, sm.TotalTime)
			if i < 20 {
				lm, err := store.Verify(b, filepath.Join(dir, "broker"), filepath.Join(dir, "saves"))
				if err != nil {
					sess.Close()
					return nil, err
				}
				loads = append(loads, lm.TotalTime)
			}
		}
		sess.Close()
		_ = b.UndefineCounter(ic.nvIdx)
		rows = append(rows, E5Row{
			Config: ic.name, Confidentiality: true, Integrity: true,
			RollbackResist: ic.rbDesc, CrashSafe: true,
			SaveLatency: calcStats(saves), LoadLatency: calcStats(loads), EnvelopeBytes: sz,
		})
	}

	// Suppress unused import check if tpm2 is referenced elsewhere.
	_ = tpm2.TPMAlgSHA256
	return rows, nil
}
