package wrap

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Darsua/ironseal/internal/crypto"
	"github.com/Darsua/ironseal/internal/store"
	"github.com/Darsua/ironseal/internal/tpm"
)

func TestWrapLifecycleAutosavePermadeathAndRollback(t *testing.T) {
	root := t.TempDir()
	inst, err := tpm.StartSWTPM(filepath.Join(root, "swtpm"))
	if err != nil {
		t.Fatalf("start swtpm: %v", err)
	}
	defer inst.Stop()

	backend, err := tpm.OpenSWTPMSocket(inst.ServerSock)
	if err != nil {
		t.Fatalf("open swtpm: %v", err)
	}
	defer backend.Close()

	brokerDir := filepath.Join(root, "broker")
	saveDir := filepath.Join(root, "sealed")
	gameDir := filepath.Join(root, "game_data")
	target := filepath.Join(gameDir, "continue.sav")

	// Session 1: Simulate a real game performing 3 beacon autosaves (including an unlink+rename atomic save!).
	script1 := `
set -e
printf "beacon-1-hull-30" > "$TARGET"
sleep 0.08
printf "beacon-2-hull-25" > "$TARGET.tmp"
rm -f "$TARGET"
mv "$TARGET.tmp" "$TARGET"
sleep 0.08
printf "beacon-3-hull-18" > "$TARGET"
sleep 0.08
`
	sum1, err := Run(context.Background(), Config{
		Backend:        backend,
		BrokerDir:      brokerDir,
		SaveDir:        saveDir,
		TargetFile:     target,
		NVIndex:        0x01800601,
		EpochK:         1,
		AlgID:          crypto.AlgXChaCha20Poly1305,
		Mode:           crypto.ModePolicyNV,
		GameCmd:        []string{"bash", "-c", script1},
		GameEnv:        []string{"TARGET=" + target},
		DeleteDebounce: 120 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Session 1 Run: %v", err)
	}
	if sum1.Permadeath {
		t.Fatalf("unlink+rename falsely triggered permadeath!")
	}
	if sum1.AutosavesSealed < 2 {
		t.Fatalf("expected >=2 autosaves sealed, got %d (events=%+v)", sum1.AutosavesSealed, sum1.Events)
	}
	// Plaintext working save must be shredded on exit!
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("plaintext working save was not removed on exit")
	}

	// Attacker takes a full backup of IronSeal's saveDir BEFORE entering the boss fight!
	backupCurrent, _ := os.ReadFile(filepath.Join(saveDir, store.FileSaveCurrent))
	backupLog, _ := os.ReadFile(filepath.Join(saveDir, store.FileChainLog))

	// Session 2: Relaunch game -> IronSeal restores beacon-3 save -> player fights boss and DIES (game deletes continue.sav!).
	script2 := `
set -e
CUR=$(cat "$TARGET")
if [ "$CUR" != "beacon-3-hull-18" ]; then
  echo "WRONG RESTORED SAVE: $CUR" >&2
  exit 2
fi
printf "beacon-4-boss-fight" > "$TARGET"
sleep 0.08
rm -f "$TARGET"
sleep 0.25
`
	sum2, err := Run(context.Background(), Config{
		Backend:        backend,
		BrokerDir:      brokerDir,
		SaveDir:        saveDir,
		TargetFile:     target,
		NVIndex:        0x01800601,
		EpochK:         1,
		AlgID:          crypto.AlgXChaCha20Poly1305,
		Mode:           crypto.ModePolicyNV,
		GameCmd:        []string{"bash", "-c", script2},
		GameEnv:        []string{"TARGET=" + target},
		DeleteDebounce: 120 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Session 2 Run: %v", err)
	}
	if !sum2.Permadeath {
		t.Fatalf("expected permadeath tombstone when game deleted continue.sav!")
	}

	// Attempt A: Relaunching directly after permadeath MUST be refused by ErrPermadeathEnforced.
	_, err = Run(context.Background(), Config{
		Backend:    backend,
		BrokerDir:  brokerDir,
		SaveDir:    saveDir,
		TargetFile: target,
		GameCmd:    []string{"true"},
	})
	if !errors.Is(err, ErrPermadeathEnforced) {
		t.Fatalf("expected ErrPermadeathEnforced, got %v", err)
	}

	// Attempt B: Attacker restores pre-boss backup of save.current + chain.log AND plants fake continue.sav -> MUST BE BLOCKED BY TPM!
	_ = os.WriteFile(filepath.Join(saveDir, store.FileSaveCurrent), backupCurrent, 0o644)
	_ = os.WriteFile(filepath.Join(saveDir, store.FileChainLog), backupLog, 0o644)
	_ = os.WriteFile(target, []byte("beacon-3-hull-18"), 0o644)
	_, err = Run(context.Background(), Config{
		Backend:    backend,
		BrokerDir:  brokerDir,
		SaveDir:    saveDir,
		TargetFile: target,
		GameCmd:    []string{"true"},
	})
	if !errors.Is(err, store.ErrRollbackDetected) {
		t.Fatalf("expected ErrRollbackDetected on post-death save-scum, got %v", err)
	}
}
