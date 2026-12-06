package wrap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/Darsua/ironseal/internal/crypto"
	"github.com/Darsua/ironseal/internal/store"
	"github.com/Darsua/ironseal/internal/tpm"
)

const (
	// Tagged payload header distinguishing live game saves from permadeath tombstones.
	PayloadTagLive      byte = 0x01
	PayloadTagTombstone byte = 0x02
)

var (
	ErrPermadeathEnforced = errors.New("campaign ended: permadeath tombstone sealed by TPM")
)

type Config struct {
	Backend        tpm.Backend
	BrokerDir      string
	SaveDir        string
	TargetFile     string // Plaintext save path read/written by the real game (e.g. ~/.local/share/FasterThanLight/hs_mv_continue.sav)
	NVIndex        uint32
	EpochK         uint32
	AlgID          uint8
	Mode           uint8
	GameCmd        []string // Command + args to launch the real game
	GameEnv        []string // Extra environment variables (e.g. XDG_DATA_HOME=...)
	GameWorkDir    string
	DeleteDebounce time.Duration // Prevents false tombstones on games doing unlink+rename (default 150ms)
	KeepPlaintext  bool          // Default false: shred plaintext TargetFile on exit
}

type EventLog struct {
	Timestamp        string  `json:"timestamp"`
	Kind             string  `json:"kind"` // "init", "autosave", "tombstone", "exit_checkpoint"
	Seq              uint64  `json:"seq"`
	Ctr              uint64  `json:"ctr"`
	PayloadBytes     int     `json:"payload_bytes"`
	EpochIncremented bool    `json:"epoch_incremented"`
	SaveLatencyMs    float64 `json:"save_latency_ms"`
}

type RunSummary struct {
	TargetFile      string     `json:"target_file"`
	GameExitCode    int        `json:"game_exit_code"`
	InitialSeq      uint64     `json:"initial_seq"`
	FinalSeq        uint64     `json:"final_seq"`
	FinalCtr        uint64     `json:"final_ctr"`
	AutosavesSealed int        `json:"autosaves_sealed"`
	Permadeath      bool       `json:"permadeath"`
	Events          []EventLog `json:"events"`
}

func encodeLive(raw []byte) []byte {
	out := make([]byte, 1+len(raw))
	out[0] = PayloadTagLive
	copy(out[1:], raw)
	return out
}

func encodeTombstone(reason string) []byte {
	out := make([]byte, 1+len(reason))
	out[0] = PayloadTagTombstone
	copy(out[1:], reason)
	return out
}

func decodePayload(data []byte) (isTombstone bool, raw []byte, err error) {
	if len(data) == 0 {
		return false, nil, fmt.Errorf("empty wrapped payload")
	}
	switch data[0] {
	case PayloadTagLive:
		return false, data[1:], nil
	case PayloadTagTombstone:
		return true, data[1:], nil
	default:
		return false, nil, fmt.Errorf("unknown wrapped payload tag 0x%02x", data[0])
	}
}

// Run launches a real game process under IronSeal's transparent save-file protector.
func Run(ctx context.Context, cfg Config) (*RunSummary, error) {
	if cfg.TargetFile == "" {
		return nil, fmt.Errorf("target save file path is required")
	}
	if len(cfg.GameCmd) == 0 {
		return nil, fmt.Errorf("game command is required")
	}
	if cfg.DeleteDebounce <= 0 {
		cfg.DeleteDebounce = 150 * time.Millisecond
	}
	if cfg.EpochK == 0 {
		cfg.EpochK = 1
	}
	if cfg.AlgID == 0 {
		cfg.AlgID = crypto.AlgXChaCha20Poly1305
	}
	if cfg.Mode == 0 {
		cfg.Mode = crypto.ModePolicyNV
	}

	targetDir := filepath.Dir(cfg.TargetFile)
	targetBase := filepath.Base(cfg.TargetFile)
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir target dir: %w", err)
	}

	summary := &RunSummary{TargetFile: cfg.TargetFile}
	brokerMetaPath := filepath.Join(cfg.BrokerDir, store.FileBrokerMeta)

	var (
		sess         *store.Session
		lastFileHash [32]byte
		hasLastHash  bool
		permadeath   bool
	)

	// Phase 1: Open existing IronSeal campaign OR initialize from existing/empty TargetFile.
	if _, err := os.Stat(brokerMetaPath); err == nil {
		s, pt, _, err := store.Open(cfg.Backend, cfg.BrokerDir, cfg.SaveDir)
		if err != nil {
			return nil, fmt.Errorf("pre-launch verification failed (refusing to launch game): %w", err)
		}
		sess = s
		defer sess.Close()
		summary.InitialSeq = sess.Seq()

		isTomb, raw, err := decodePayload(pt)
		if err != nil {
			return nil, err
		}
		if isTomb {
			// Enforce permadeath: ensure TargetFile does NOT exist even if user tried to plant a backup!
			_ = os.Remove(cfg.TargetFile)
			return nil, fmt.Errorf("%w (%s; seq=%d, ctr=%d)", ErrPermadeathEnforced, string(raw), sess.Seq(), sess.Ctr())
		}

		// Restore authenticated plaintext working save for the game (mode 0600).
		if len(raw) > 0 {
			if err := writeWorkingFile(cfg.TargetFile, raw); err != nil {
				return nil, fmt.Errorf("stage working save: %w", err)
			}
			lastFileHash = sha256.Sum256(raw)
			hasLastHash = true
		} else {
			_ = os.Remove(cfg.TargetFile)
		}
	} else {
		var initRaw []byte
		if b, err := os.ReadFile(cfg.TargetFile); err == nil {
			initRaw = b
			lastFileHash = sha256.Sum256(b)
			hasLastHash = true
		}
		s, m, err := store.Init(cfg.Backend, store.InitConfig{
			BrokerDir: cfg.BrokerDir,
			SaveDir:   cfg.SaveDir,
			NVIndex:   cfg.NVIndex,
			EpochK:    cfg.EpochK,
			AlgID:     cfg.AlgID,
			Mode:      cfg.Mode,
		}, encodeLive(initRaw))
		if err != nil {
			return nil, fmt.Errorf("init wrapped campaign: %w", err)
		}
		sess = s
		defer sess.Close()
		summary.InitialSeq = sess.Seq()
		summary.Events = append(summary.Events, EventLog{
			Timestamp:        time.Now().Format(time.RFC3339Nano),
			Kind:             "init",
			Seq:              m.Seq,
			Ctr:              m.Ctr,
			PayloadBytes:     len(initRaw),
			EpochIncremented: true,
			SaveLatencyMs:    float64(m.TotalTime.Nanoseconds()) / 1e6,
		})
	}

	// Phase 2: Set up Linux inotify watcher on targetDir before launching the game.
	ifd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("inotify_init1: %w", err)
	}
	defer unix.Close(ifd)

	watchMask := uint32(unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO | unix.IN_DELETE | unix.IN_MOVED_FROM)
	wd, err := unix.InotifyAddWatch(ifd, targetDir, watchMask)
	if err != nil {
		return nil, fmt.Errorf("inotify_add_watch(%s): %w", targetDir, err)
	}
	defer unix.InotifyRmWatch(ifd, uint32(wd))

	// Phase 3: Launch the real game subprocess.
	cmd := exec.CommandContext(ctx, cfg.GameCmd[0], cfg.GameCmd[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	if cfg.GameWorkDir != "" {
		cmd.Dir = cfg.GameWorkDir
	}
	if len(cfg.GameEnv) > 0 {
		cmd.Env = append(os.Environ(), cfg.GameEnv...)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start game %q: %w", cfg.GameCmd[0], err)
	}

	doneCh := make(chan error, 1)
	go func() { doneCh <- cmd.Wait() }()

	sealCurrent := func(kind string, forceCheckpoint bool) error {
		raw, err := os.ReadFile(cfg.TargetFile)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		h := sha256.Sum256(raw)
		if hasLastHash && bytes.Equal(h[:], lastFileHash[:]) && !forceCheckpoint {
			return nil
		}
		m, err := sess.Save(encodeLive(raw), forceCheckpoint)
		if err != nil {
			return err
		}
		lastFileHash = h
		hasLastHash = true
		permadeath = false
		summary.Permadeath = false
		if kind == "autosave" {
			summary.AutosavesSealed++
		}
		summary.Events = append(summary.Events, EventLog{
			Timestamp:        time.Now().Format(time.RFC3339Nano),
			Kind:             kind,
			Seq:              m.Seq,
			Ctr:              m.Ctr,
			PayloadBytes:     len(raw),
			EpochIncremented: m.EpochIncremented,
			SaveLatencyMs:    float64(m.TotalTime.Nanoseconds()) / 1e6,
		})
		return nil
	}

	sealTombstone := func(reason string) error {
		if permadeath {
			return nil
		}
		m, err := sess.Save(encodeTombstone(reason), true) // ForceCheckpoint=true immediately advances TPM counter!
		if err != nil {
			return err
		}
		permadeath = true
		hasLastHash = false
		summary.Permadeath = true
		summary.Events = append(summary.Events, EventLog{
			Timestamp:        time.Now().Format(time.RFC3339Nano),
			Kind:             "tombstone",
			Seq:              m.Seq,
			Ctr:              m.Ctr,
			PayloadBytes:     0,
			EpochIncremented: m.EpochIncremented,
			SaveLatencyMs:    float64(m.TotalTime.Nanoseconds()) / 1e6,
		})
		return nil
	}

	// Phase 4: Event loop watching inotify events while the game runs.
	var (
		pendingDeleteTimer *time.Timer
		pendingDeleteCh    <-chan time.Time
		watchErr           error
		gameErr            error
		gameDone           bool
	)
	pollTicker := time.NewTicker(20 * time.Millisecond)
	defer pollTicker.Stop()

	readEvents := func() (wrote, deleted bool) {
		var buf [4096]byte
		for {
			n, err := unix.Read(ifd, buf[:])
			if n <= 0 || err != nil {
				break
			}
			for off := 0; off < n; {
				ev := (*unix.InotifyEvent)(unsafe.Pointer(&buf[off]))
				nameStart := off + unix.SizeofInotifyEvent
				nameEnd := nameStart + int(ev.Len)
				if nameEnd > n {
					break
				}
				name := strings.TrimRight(string(buf[nameStart:nameEnd]), "\x00")
				if name == targetBase {
					if ev.Mask&(unix.IN_CLOSE_WRITE|unix.IN_MOVED_TO) != 0 {
						wrote = true
					}
					if ev.Mask&(unix.IN_DELETE|unix.IN_MOVED_FROM) != 0 {
						deleted = true
					}
				}
				off = nameEnd
			}
		}
		return wrote, deleted
	}

	for !gameDone {
		select {
		case gameErr = <-doneCh:
			gameDone = true
		case <-pendingDeleteCh:
			pendingDeleteCh = nil
			if _, err := os.Stat(cfg.TargetFile); os.IsNotExist(err) {
				if err := sealTombstone("save_deleted_by_game"); err != nil {
					watchErr = err
				}
			}
		case <-pollTicker.C:
			wrote, deleted := readEvents()
			if wrote {
				if pendingDeleteTimer != nil {
					pendingDeleteTimer.Stop()
					pendingDeleteCh = nil
				}
				if err := sealCurrent("autosave", false); err != nil {
					watchErr = err
				}
			} else if deleted && hasLastHash {
				if pendingDeleteTimer != nil {
					pendingDeleteTimer.Stop()
				}
				pendingDeleteTimer = time.NewTimer(cfg.DeleteDebounce)
				pendingDeleteCh = pendingDeleteTimer.C
			}
		}
	}

	if pendingDeleteTimer != nil {
		pendingDeleteTimer.Stop()
	}

	// Drain any final inotify events emitted right as the game exited.
	wrote, deleted := readEvents()
	if wrote {
		if err := sealCurrent("autosave", false); err != nil && watchErr == nil {
			watchErr = err
		}
	}

	// Phase 5: Final exit reconciliation (either permadeath tombstone or exit ForceCheckpoint).
	if !permadeath {
		if _, err := os.Stat(cfg.TargetFile); os.IsNotExist(err) {
			if hasLastHash || deleted {
				if err := sealTombstone("save_deleted_on_exit"); err != nil && watchErr == nil {
					watchErr = err
				}
			}
		} else {
			// Check if save changed since last sealed hash OR if current epoch hasn't been checkpointed yet.
			raw, rErr := os.ReadFile(cfg.TargetFile)
			if rErr == nil {
				h := sha256.Sum256(raw)
				changed := !hasLastHash || !bytes.Equal(h[:], lastFileHash[:])
				if changed {
					if err := sealCurrent("exit_checkpoint", true); err != nil && watchErr == nil {
						watchErr = err
					}
				}
			}
		}
	}

	// Shred/remove plaintext working save on exit to block offline save editors / RNG scouters.
	if !cfg.KeepPlaintext {
		shredFile(cfg.TargetFile)
	}

	if gameErr != nil {
		var exitErr *exec.ExitError
		if errors.As(gameErr, &exitErr) {
			summary.GameExitCode = exitErr.ExitCode()
		} else {
			return summary, gameErr
		}
	}
	summary.FinalSeq = sess.Seq()
	summary.FinalCtr = sess.Ctr()
	if watchErr != nil {
		return summary, watchErr
	}
	return summary, nil
}

func writeWorkingFile(path string, data []byte) error {
	tmp := path + ".ironseal.tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func shredFile(path string) {
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	if info.Size() > 0 {
		if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
			zeros := make([]byte, min(int(info.Size()), 65536))
			rem := info.Size()
			for rem > 0 {
				n := min(rem, int64(len(zeros)))
				_, _ = f.Write(zeros[:n])
				rem -= n
			}
			_ = f.Sync()
			_ = f.Close()
		}
	}
	_ = os.Remove(path)
}

// Ensure binary import used cleanly if needed in future extensions.
var _ = binary.BigEndian
