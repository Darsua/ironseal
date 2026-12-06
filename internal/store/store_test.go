package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Darsua/ironseal/internal/crypto"
	"github.com/Darsua/ironseal/internal/tpm"
)

func setupTestEnv(t *testing.T, epochK uint32, algID, mode uint8) (*tpm.SWTPMInstance, *tpm.TPM2Backend, string, string, *Session) {
	t.Helper()
	root := t.TempDir()
	inst, err := tpm.StartSWTPM(filepath.Join(root, "swtpm"))
	if err != nil {
		t.Fatalf("start swtpm: %v", err)
	}
	t.Cleanup(func() { _ = inst.Stop() })

	backend, err := tpm.OpenSWTPMSocket(inst.ServerSock)
	if err != nil {
		t.Fatalf("open swtpm: %v", err)
	}
	t.Cleanup(func() { _ = backend.Close() })

	brokerDir := filepath.Join(root, "broker")
	saveDir := filepath.Join(root, "saves")
	sess, _, err := Init(backend, InitConfig{
		BrokerDir: brokerDir,
		SaveDir:   saveDir,
		NVIndex:   0x01800020,
		EpochK:    epochK,
		AlgID:     algID,
		Mode:      mode,
	}, []byte(`{"turn":1,"hp":100}`))
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	t.Cleanup(func() { sess.Close() })
	return inst, backend, brokerDir, saveDir, sess
}

func TestE1SecurityMatrix(t *testing.T) {
	_, backend, brokerDir, saveDir, sess := setupTestEnv(t, 1, crypto.AlgXChaCha20Poly1305, crypto.ModePolicyNV)

	// Advance to turn 2 and snapshot save.current + chain.log (attacker save-scum backup).
	if _, err := sess.Save([]byte(`{"turn":2,"hp":90}`), false); err != nil {
		t.Fatalf("Save turn 2: %v", err)
	}
	backupSave, _ := os.ReadFile(filepath.Join(saveDir, FileSaveCurrent))
	backupLog, _ := os.ReadFile(filepath.Join(saveDir, FileChainLog))

	// Advance to turn 3 (player takes fatal hit!).
	if _, err := sess.Save([]byte(`{"turn":3,"hp":0}`), false); err != nil {
		t.Fatalf("Save turn 3: %v", err)
	}
	turn3Save, _ := os.ReadFile(filepath.Join(saveDir, FileSaveCurrent))
	turn3Log, _ := os.ReadFile(filepath.Join(saveDir, FileChainLog))

	// Baseline valid load at turn 3.
	loadedSess, pt, _, err := Open(backend, brokerDir, saveDir)
	if err != nil {
		t.Fatalf("valid Open turn 3 failed: %v", err)
	}
	loadedSess.Close()
	if string(pt) != `{"turn":3,"hp":0}` {
		t.Fatalf("unexpected state: %s", string(pt))
	}

	// Attack 1: Rollback (restore turn 2 save.current + chain.log after TPM advanced to ctr=3).
	_ = os.WriteFile(filepath.Join(saveDir, FileSaveCurrent), backupSave, 0o644)
	_ = os.WriteFile(filepath.Join(saveDir, FileChainLog), backupLog, 0o644)
	if _, _, _, err := Open(backend, brokerDir, saveDir); !errors.Is(err, ErrRollbackDetected) {
		t.Fatalf("Attack 1 (Rollback): expected ErrRollbackDetected, got %v", err)
	}

	// Restore valid turn 3 for subsequent attacks.
	_ = os.WriteFile(filepath.Join(saveDir, FileSaveCurrent), turn3Save, 0o644)
	_ = os.WriteFile(filepath.Join(saveDir, FileChainLog), turn3Log, 0o644)

	// Attack 2: Ciphertext bit-flip tampering.
	tamperedCT := append([]byte(nil), turn3Save...)
	tamperedCT[len(tamperedCT)-1] ^= 0x01
	_ = os.WriteFile(filepath.Join(saveDir, FileSaveCurrent), tamperedCT, 0o644)
	if _, _, _, err := Open(backend, brokerDir, saveDir); !errors.Is(err, crypto.ErrDecryptFailed) {
		t.Fatalf("Attack 2 (Ciphertext Tamper): expected ErrDecryptFailed, got %v", err)
	}

	// Attack 3: Header/Payload cross-version splice (turn 3 header + turn 2 ciphertext).
	env2, _, _ := crypto.UnmarshalEnvelope(backupSave)
	env3, _, _ := crypto.UnmarshalEnvelope(turn3Save)
	spliced := *env3
	spliced.Ciphertext = env2.Ciphertext
	splicedRaw, _ := spliced.Marshal()
	_ = os.WriteFile(filepath.Join(saveDir, FileSaveCurrent), splicedRaw, 0o644)
	if _, _, _, err := Open(backend, brokerDir, saveDir); err == nil {
		t.Fatalf("Attack 3 (Cross-Version Splice): expected failure, got nil")
	}

	// Restore turn 3 save; Attack 4: Chain truncation / mid-chain tamper.
	_ = os.WriteFile(filepath.Join(saveDir, FileSaveCurrent), turn3Save, 0o644)
	truncLog := turn3Log[:crypto.ChainLogHdrSize+crypto.ChainRecordSize] // keep only seq=1 (dropped seq=2 & 3)
	_ = os.WriteFile(filepath.Join(saveDir, FileChainLog), truncLog, 0o644)
	if _, _, _, err := Open(backend, brokerDir, saveDir); !errors.Is(err, crypto.ErrChainBroken) {
		t.Fatalf("Attack 4a (Chain Truncation): expected ErrChainBroken, got %v", err)
	}

	tamperedLog := append([]byte(nil), turn3Log...)
	tamperedLog[crypto.ChainLogHdrSize+20] ^= 0x80 // flip bit in record 1
	_ = os.WriteFile(filepath.Join(saveDir, FileChainLog), tamperedLog, 0o644)
	if _, _, _, err := Open(backend, brokerDir, saveDir); !errors.Is(err, crypto.ErrChainBroken) {
		t.Fatalf("Attack 4b (Mid-Chain Edit): expected ErrChainBroken, got %v", err)
	}

	// Restore turn 3 log; Attack 5: Offline / wrong-TPM decryption attempt.
	_ = os.WriteFile(filepath.Join(saveDir, FileChainLog), turn3Log, 0o644)
	otherInst, err := tpm.StartSWTPM(filepath.Join(t.TempDir(), "other-tpm"))
	if err != nil {
		t.Fatalf("start other swtpm: %v", err)
	}
	defer otherInst.Stop()
	otherBackend, err := tpm.OpenSWTPMSocket(otherInst.ServerSock)
	if err != nil {
		t.Fatalf("open other swtpm: %v", err)
	}
	defer otherBackend.Close()
	if _, _, _, err := Open(otherBackend, brokerDir, saveDir); err == nil {
		t.Fatalf("Attack 5 (Different TPM): expected failure, got nil")
	}

	// Attack 6: Offline attestation verification (NV_Certify + challenge nonce).
	var nonce [32]byte
	copy(nonce[:], bytes.Repeat([]byte{0x5A}, 32))
	bundle, err := sess.Certify(nonce)
	if err != nil {
		t.Fatalf("Certify: %v", err)
	}
	if err := VerifyCertBundle(bundle, filepath.Join(saveDir, FileChainLog), nonce); err != nil {
		t.Fatalf("VerifyCertBundle(valid): %v", err)
	}
	// Replay with wrong challenge nonce must fail.
	var wrongNonce [32]byte
	if err := VerifyCertBundle(bundle, filepath.Join(saveDir, FileChainLog), wrongNonce); err == nil {
		t.Fatalf("expected VerifyCertBundle failure with mismatched challenge nonce")
	}
}

func TestCrashRecoveryAllFaultPoints(t *testing.T) {
	faults := []struct {
		name         string
		fault        CrashFault
		wantSeq      uint64
		wantState    string
		wantRecover  bool
		wantHealLog  bool
	}{
		{
			name:        "crash_before_nv_increment",
			fault:       FaultBeforeNVIncrement,
			wantSeq:     1,
			wantState:   `{"turn":1,"hp":100}`,
			wantRecover: false,
			wantHealLog: false,
		},
		{
			name:        "crash_after_nv_increment_before_rename",
			fault:       FaultAfterNVIncrementBeforeRename,
			wantSeq:     2,
			wantState:   `{"turn":2,"hp":85}`,
			wantRecover: true,
			wantHealLog: true,
		},
		{
			name:        "crash_after_rename_before_chainlog",
			fault:       FaultAfterRenameBeforeChainLog,
			wantSeq:     2,
			wantState:   `{"turn":2,"hp":85}`,
			wantRecover: false,
			wantHealLog: true,
		},
		{
			name:        "crash_torn_chainlog_tail",
			fault:       FaultTornChainLog,
			wantSeq:     2,
			wantState:   `{"turn":2,"hp":85}`,
			wantRecover: false,
			wantHealLog: true,
		},
	}

	for _, tc := range faults {
		t.Run(tc.name, func(t *testing.T) {
			_, backend, brokerDir, saveDir, sess := setupTestEnv(t, 1, crypto.AlgAES256GCM, crypto.ModePolicyNV)
			sess.Fault = tc.fault

			if _, err := sess.Save([]byte(`{"turn":2,"hp":85}`), false); !errors.Is(err, ErrFaultInjected) {
				t.Fatalf("expected ErrFaultInjected, got %v", err)
			}

			recovered, pt, lm, err := Open(backend, brokerDir, saveDir)
			if err != nil {
				t.Fatalf("Open after %s failed: %v", tc.name, err)
			}
			defer recovered.Close()

			if recovered.Seq() != tc.wantSeq || string(pt) != tc.wantState {
				t.Fatalf("got seq=%d state=%s, want seq=%d state=%s", recovered.Seq(), string(pt), tc.wantSeq, tc.wantState)
			}
			if lm.RecoveredFromCrash != tc.wantRecover || lm.HealedChainLog != tc.wantHealLog {
				t.Fatalf("metrics mismatch: recovered=%v healed=%v, want %v/%v",
					lm.RecoveredFromCrash, lm.HealedChainLog, tc.wantRecover, tc.wantHealLog)
			}

			// Subsequent save must succeed cleanly after recovery.
			if _, err := recovered.Save([]byte(`{"turn":next}`), false); err != nil {
				t.Fatalf("post-recovery Save failed: %v", err)
			}
		})
	}
}

func TestEpochBatchingModeAndForceCheckpoint(t *testing.T) {
	_, backend, brokerDir, saveDir, sess := setupTestEnv(t, 5, crypto.AlgXChaCha20Poly1305, crypto.ModePolicyNV)

	// seq=1 (init): ctr=1. Saves seq=2..5 stay at ctr=1 (zero TPM increments).
	for seq := uint64(2); seq <= 5; seq++ {
		m, err := sess.Save([]byte(`{"step":"intra"}`), false)
		if err != nil {
			t.Fatalf("save seq %d: %v", seq, err)
		}
		if m.EpochIncremented || m.Ctr != 1 {
			t.Fatalf("seq %d unexpectedly incremented counter: %+v", seq, m)
		}
	}

	// seq=6: (6-1)%5 == 0 -> must increment to ctr=2!
	m6, err := sess.Save([]byte(`{"step":"epoch"}`), false)
	if err != nil {
		t.Fatalf("save seq 6: %v", err)
	}
	if !m6.EpochIncremented || m6.Ctr != 2 {
		t.Fatalf("seq 6 should have incremented counter to 2: %+v", m6)
	}

	// seq=7 with explicit ForceCheckpoint -> must increment immediately to ctr=3!
	m7, err := sess.Save([]byte(`{"step":"boss_death"}`), true)
	if err != nil {
		t.Fatalf("save seq 7 checkpoint: %v", err)
	}
	if !m7.EpochIncremented || m7.Ctr != 3 {
		t.Fatalf("seq 7 checkpoint should have incremented counter to 3: %+v", m7)
	}

	// Full reload + verification must pass cleanly.
	s2, pt, _, err := Open(backend, brokerDir, saveDir)
	if err != nil {
		t.Fatalf("Open after epoch+checkpoint: %v", err)
	}
	defer s2.Close()
	if s2.Seq() != 7 || s2.Ctr() != 3 || string(pt) != `{"step":"boss_death"}` {
		t.Fatalf("unexpected state after reopen: seq=%d ctr=%d pt=%s", s2.Seq(), s2.Ctr(), string(pt))
	}
}
