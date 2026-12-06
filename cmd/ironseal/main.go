package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Darsua/ironseal/internal/bench"
	"github.com/Darsua/ironseal/internal/crypto"
	"github.com/Darsua/ironseal/internal/game"
	"github.com/Darsua/ironseal/internal/store"
	"github.com/Darsua/ironseal/internal/tpm"
	"github.com/Darsua/ironseal/internal/wrap"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "init":
		err = cmdInit(args)
	case "play":
		err = cmdPlay(args)
	case "load":
		err = cmdLoad(args)
	case "verify":
		err = cmdVerify(args)
	case "certify":
		err = cmdCertify(args)
	case "verify-cert":
		err = cmdVerifyCert(args)
	case "wrap":
		err = cmdWrap(args)
	case "bench":
		err = cmdBench(args)
	default:
		usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ironseal %s error: %v\n", sub, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `IronSeal — Rollback-Resistant Save-File Protection (TPM 2.0 + AEAD + Hash Chains)

Usage:
  ironseal init        [flags]   Initialize a new Ironman campaign & TPM NV counter
  ironseal play        [flags]   Advance simulated Ironman turns and seal saves
  ironseal load        [flags]   Load, verify, and (if needed) crash-recover save
  ironseal verify      [flags]   Read-only integrity, TPM counter & hash-chain audit
  ironseal certify     [flags]   Generate TPM2_NV_Certify completion receipt
  ironseal verify-cert [flags]   Offline cryptographic verification of receipt (no TPM)
  ironseal wrap        [flags] -- <game cmd...>
                                 Transparently protect a real game's save file via inotify
  ironseal bench       [flags]   Run E1-E5 evaluation benchmarks (--suite all|e1..e5)`)
}

func openBackend(swtpmSock string, hwTPM bool, hwDev string) (tpm.Backend, error) {
	if hwTPM {
		return tpm.OpenHardwareTPM(hwDev)
	}
	if swtpmSock == "" {
		return nil, fmt.Errorf("specify --swtpm-sock <path> or --hw-tpm")
	}
	return tpm.OpenSWTPMSocket(swtpmSock)
}

func printOut(asJSON bool, v any, plain string) {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(v)
		return
	}
	fmt.Println(plain)
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	brokerDir := fs.String("broker-dir", ".ironseal-broker", "Broker directory (privileged auth & AK store)")
	saveDir := fs.String("save-dir", "./saves", "Player save directory")
	swtpmSock := fs.String("swtpm-sock", "", "Path to swtpm Unix socket")
	hwTPM := fs.Bool("hw-tpm", false, "Use Linux hardware TPM (/dev/tpmrm0)")
	hwDev := fs.String("hw-dev", "/dev/tpmrm0", "Hardware TPM device path")
	nvIndex := fs.Uint("nv-index", 0x01800001, "TPM NV monotonic counter index")
	epochK := fs.Uint("epoch-k", 1, "Epoch cadence K (saves per TPM counter increment)")
	algName := fs.String("alg", "xchacha20-poly1305", "AEAD cipher (xchacha20-poly1305 | aes-256-gcm)")
	modeName := fs.String("mode", "policynv", "Protection mode (policynv | software)")
	campaign := fs.String("campaign", "ironman-run-1", "Campaign name")
	payloadKB := fs.Int("payload-kb", 4, "Target save payload size in KiB")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	algID, err := crypto.ParseAlg(*algName)
	if err != nil {
		return err
	}
	mode, err := crypto.ParseMode(*modeName)
	if err != nil {
		return err
	}
	backend, err := openBackend(*swtpmSock, *hwTPM, *hwDev)
	if err != nil {
		return err
	}
	defer backend.Close()

	gs := game.NewState(*campaign, uint64(time.Now().UnixNano()), (*payloadKB)<<10)
	pt, err := gs.Marshal()
	if err != nil {
		return err
	}
	sess, metrics, err := store.Init(backend, store.InitConfig{
		BrokerDir: *brokerDir,
		SaveDir:   *saveDir,
		NVIndex:   uint32(*nvIndex),
		EpochK:    uint32(*epochK),
		AlgID:     algID,
		Mode:      mode,
	}, pt)
	if err != nil {
		return err
	}
	defer sess.Close()

	cid := sess.CampaignID()
	gen := sess.Genesis()
	tip := sess.TipHash()
	res := map[string]any{
		"status":      "initialized",
		"campaign_id": hex.EncodeToString(cid[:]),
		"nv_index":    fmt.Sprintf("0x%08x", sess.NVIndex()),
		"seq":         sess.Seq(),
		"ctr":         sess.Ctr(),
		"epoch_k":     sess.EpochK(),
		"alg":         crypto.AlgName(sess.AlgID()),
		"mode":        crypto.ModeName(sess.Mode()),
		"genesis":     hex.EncodeToString(gen[:]),
		"tip_hash":    hex.EncodeToString(tip[:]),
		"metrics":     metrics,
	}
	printOut(*asJSON, res, fmt.Sprintf("Initialized campaign %s (nv=0x%08x, ctr=%d, seq=%d, mode=%s, alg=%s)",
		res["campaign_id"], sess.NVIndex(), sess.Ctr(), sess.Seq(), crypto.ModeName(sess.Mode()), crypto.AlgName(sess.AlgID())))
	return nil
}

func cmdPlay(args []string) error {
	fs := flag.NewFlagSet("play", flag.ExitOnError)
	brokerDir := fs.String("broker-dir", ".ironseal-broker", "Broker directory")
	saveDir := fs.String("save-dir", "./saves", "Player save directory")
	swtpmSock := fs.String("swtpm-sock", "", "Path to swtpm Unix socket")
	hwTPM := fs.Bool("hw-tpm", false, "Use Linux hardware TPM")
	hwDev := fs.String("hw-dev", "/dev/tpmrm0", "Hardware TPM device path")
	turns := fs.Int("turns", 1, "Number of turns to play")
	checkpoint := fs.Bool("checkpoint", false, "Force TPM monotonic counter increment on final turn")
	payloadKB := fs.Int("payload-kb", 4, "Target save payload size in KiB")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	backend, err := openBackend(*swtpmSock, *hwTPM, *hwDev)
	if err != nil {
		return err
	}
	defer backend.Close()

	sess, pt, lm, err := store.Open(backend, *brokerDir, *saveDir)
	if err != nil {
		return err
	}
	defer sess.Close()

	gs, err := game.UnmarshalState(pt)
	if err != nil {
		return err
	}

	var history []*store.SaveMetrics
	for i := 0; i < *turns; i++ {
		cp := gs.Step((*payloadKB) << 10)
		if *checkpoint && i == *turns-1 {
			cp = true
		}
		raw, err := gs.Marshal()
		if err != nil {
			return err
		}
		sm, err := sess.Save(raw, cp)
		if err != nil {
			return err
		}
		history = append(history, sm)
	}

	tip := sess.TipHash()
	res := map[string]any{
		"status":         "saved",
		"turn":           gs.Turn,
		"hp":             gs.HP,
		"gold":           gs.Gold,
		"floor":          gs.Floor,
		"last_event":     gs.LastEvent,
		"seq":            sess.Seq(),
		"ctr":            sess.Ctr(),
		"tip_hash":       hex.EncodeToString(tip[:]),
		"load_metrics":   lm,
		"turns_executed": len(history),
		"last_save":      history[len(history)-1],
	}
	printOut(*asJSON, res, fmt.Sprintf("Played %d turn(s): turn=%d floor=%d hp=%d gold=%d event=%s (seq=%d, ctr=%d)",
		len(history), gs.Turn, gs.Floor, gs.HP, gs.Gold, gs.LastEvent, sess.Seq(), sess.Ctr()))
	return nil
}

func cmdLoad(args []string) error {
	fs := flag.NewFlagSet("load", flag.ExitOnError)
	brokerDir := fs.String("broker-dir", ".ironseal-broker", "Broker directory")
	saveDir := fs.String("save-dir", "./saves", "Player save directory")
	swtpmSock := fs.String("swtpm-sock", "", "Path to swtpm Unix socket")
	hwTPM := fs.Bool("hw-tpm", false, "Use Linux hardware TPM")
	hwDev := fs.String("hw-dev", "/dev/tpmrm0", "Hardware TPM device path")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	backend, err := openBackend(*swtpmSock, *hwTPM, *hwDev)
	if err != nil {
		return err
	}
	defer backend.Close()

	sess, pt, lm, err := store.Open(backend, *brokerDir, *saveDir)
	if err != nil {
		return err
	}
	defer sess.Close()

	gs, err := game.UnmarshalState(pt)
	if err != nil {
		return err
	}
	res := map[string]any{
		"status":  "ok",
		"state":   gs,
		"metrics": lm,
	}
	printOut(*asJSON, res, fmt.Sprintf("Loaded turn=%d hp=%d floor=%d (seq=%d, ctr=%d, recovered=%v, healed_log=%v)",
		gs.Turn, gs.HP, gs.Floor, lm.Seq, lm.Ctr, lm.RecoveredFromCrash, lm.HealedChainLog))
	return nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	brokerDir := fs.String("broker-dir", ".ironseal-broker", "Broker directory")
	saveDir := fs.String("save-dir", "./saves", "Player save directory")
	swtpmSock := fs.String("swtpm-sock", "", "Path to swtpm Unix socket")
	hwTPM := fs.Bool("hw-tpm", false, "Use Linux hardware TPM")
	hwDev := fs.String("hw-dev", "/dev/tpmrm0", "Hardware TPM device path")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	backend, err := openBackend(*swtpmSock, *hwTPM, *hwDev)
	if err != nil {
		return err
	}
	defer backend.Close()

	lm, err := store.Verify(backend, *brokerDir, *saveDir)
	if err != nil {
		return err
	}
	res := map[string]any{"status": "verified", "metrics": lm}
	printOut(*asJSON, res, fmt.Sprintf("Verified save cleanly (seq=%d, ctr=%d, total=%.2fms)",
		lm.Seq, lm.Ctr, float64(lm.TotalTime.Nanoseconds())/1e6))
	return nil
}

func cmdCertify(args []string) error {
	fs := flag.NewFlagSet("certify", flag.ExitOnError)
	brokerDir := fs.String("broker-dir", ".ironseal-broker", "Broker directory")
	saveDir := fs.String("save-dir", "./saves", "Player save directory")
	swtpmSock := fs.String("swtpm-sock", "", "Path to swtpm Unix socket")
	hwTPM := fs.Bool("hw-tpm", false, "Use Linux hardware TPM")
	hwDev := fs.String("hw-dev", "/dev/tpmrm0", "Hardware TPM device path")
	nonceHex := fs.String("nonce", "", "Optional 32-byte verifier challenge nonce (64 hex chars)")
	outPath := fs.String("out", "cert.json", "Output attestation bundle path")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	nonce, err := parseNonce(*nonceHex)
	if err != nil {
		return err
	}
	backend, err := openBackend(*swtpmSock, *hwTPM, *hwDev)
	if err != nil {
		return err
	}
	defer backend.Close()

	sess, _, _, err := store.Open(backend, *brokerDir, *saveDir)
	if err != nil {
		return err
	}
	defer sess.Close()

	bundle, err := sess.Certify(nonce)
	if err != nil {
		return err
	}
	if err := store.WriteCertBundle(*outPath, bundle); err != nil {
		return err
	}
	printOut(*asJSON, bundle, fmt.Sprintf("Certified seq=%d ctr=%d tip=%s -> %s",
		bundle.Seq, bundle.Ctr, bundle.ChainTip[:16]+"...", *outPath))
	return nil
}

func cmdVerifyCert(args []string) error {
	fs := flag.NewFlagSet("verify-cert", flag.ExitOnError)
	certPath := fs.String("cert", "cert.json", "Attestation bundle path")
	chainPath := fs.String("chain", "./saves/chain.log", "Path to chain.log")
	nonceHex := fs.String("nonce", "", "Expected 32-byte challenge nonce (64 hex chars)")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	nonce, err := parseNonce(*nonceHex)
	if err != nil {
		return err
	}
	bundle, err := store.ReadCertBundle(*certPath)
	if err != nil {
		return err
	}
	if err := store.VerifyCertBundle(bundle, *chainPath, nonce); err != nil {
		return err
	}
	res := map[string]any{
		"status":   "valid",
		"seq":      bundle.Seq,
		"ctr":      bundle.Ctr,
		"chain":    bundle.ChainTip,
		"nv_index": fmt.Sprintf("0x%08x", bundle.NVIndex),
	}
	printOut(*asJSON, res, fmt.Sprintf("OFFLINE CERT VALID: seq=%d ctr=%d nv=0x%08x tip=%s",
		bundle.Seq, bundle.Ctr, bundle.NVIndex, bundle.ChainTip[:16]+"..."))
	return nil
}

func parseNonce(hexStr string) ([32]byte, error) {
	var nonce [32]byte
	if hexStr == "" {
		return nonce, nil
	}
	b, err := hex.DecodeString(hexStr)
	if err != nil || len(b) != 32 {
		return nonce, fmt.Errorf("nonce must be exact 32 bytes (64 hex chars)")
	}
	copy(nonce[:], b)
	return nonce, nil
}

func cmdWrap(args []string) error {
	fs := flag.NewFlagSet("wrap", flag.ExitOnError)
	brokerDir := fs.String("broker-dir", ".ironseal-broker", "Broker directory")
	saveDir := fs.String("save-dir", "./saves", "IronSeal sealed save directory")
	target := fs.String("target", "", "Game plaintext save file to watch & protect (e.g. ~/.local/share/FasterThanLight/hs_mv_continue.sav)")
	swtpmSock := fs.String("swtpm-sock", "", "Path to swtpm Unix socket")
	hwTPM := fs.Bool("hw-tpm", false, "Use Linux hardware TPM (/dev/tpmrm0)")
	hwDev := fs.String("hw-dev", "/dev/tpmrm0", "Hardware TPM device path")
	nvIndex := fs.Uint("nv-index", 0x01800001, "TPM NV monotonic counter index")
	epochK := fs.Uint("epoch-k", 1, "Epoch cadence K")
	algName := fs.String("alg", "xchacha20-poly1305", "AEAD cipher (xchacha20-poly1305 | aes-256-gcm)")
	modeName := fs.String("mode", "policynv", "Protection mode (policynv | software)")
	workDir := fs.String("workdir", "", "Working directory for game process")
	keepPlain := fs.Bool("keep-plaintext", false, "Keep plaintext working save on exit (default shreds it)")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	gameCmd := fs.Args()
	if len(gameCmd) == 0 {
		return fmt.Errorf("specify game command after flags (e.g. -- /path/to/game)")
	}
	algID, err := crypto.ParseAlg(*algName)
	if err != nil {
		return err
	}
	mode, err := crypto.ParseMode(*modeName)
	if err != nil {
		return err
	}
	backend, err := openBackend(*swtpmSock, *hwTPM, *hwDev)
	if err != nil {
		return err
	}
	defer backend.Close()

	summary, err := wrap.Run(context.Background(), wrap.Config{
		Backend:       backend,
		BrokerDir:     *brokerDir,
		SaveDir:       *saveDir,
		TargetFile:    *target,
		NVIndex:       uint32(*nvIndex),
		EpochK:        uint32(*epochK),
		AlgID:         algID,
		Mode:          mode,
		GameCmd:       gameCmd,
		GameWorkDir:   *workDir,
		KeepPlaintext: *keepPlain,
	})
	if err != nil {
		return err
	}
	printOut(*asJSON, summary, fmt.Sprintf("Wrapped session ended (exit=%d, seq=%d->%d, ctr=%d, autosaves=%d, permadeath=%v)",
		summary.GameExitCode, summary.InitialSeq, summary.FinalSeq, summary.FinalCtr, summary.AutosavesSealed, summary.Permadeath))
	return nil
}

func cmdBench(args []string) error {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	suite := fs.String("suite", "all", "Benchmark suite: all | e1 | e2 | e3 | e4 | e5")
	outPath := fs.String("out", "results/benchmarks.json", "Output JSON report path")
	e2Iters := fs.Int("e2-iters", 40, "Iterations per E2 configuration")
	e3SWIters := fs.Int("e3-sw-iters", 100, "Iterations for E3 swtpm")
	e3HWIters := fs.Int("e3-hw-iters", 50, "Iterations for E3 hardware TPM (max 50)")
	allowHW := fs.Bool("allow-hw-tpm", false, "Opt-in: also benchmark local /dev/tpmrm0 in E3")
	hwDev := fs.String("hw-dev", "/dev/tpmrm0", "Hardware TPM device path")
	e4Turns := fs.Int("e4-turns", 200, "Turns for E4 epoch trade-off")
	e5Iters := fs.Int("e5-iters", 50, "Iterations for E5 baselines")
	asJSON := fs.Bool("json", false, "Print full JSON to stdout")
	_ = fs.Parse(args)

	host, _ := os.Hostname()
	report := bench.SuiteReport{
		Timestamp: time.Now().Format(time.RFC3339),
		Host:      host,
	}

	runAll := (*suite == "all")
	if runAll || *suite == "e1" {
		fmt.Fprintln(os.Stderr, "[bench] Running E1: Adversarial Security Matrix...")
		r, err := bench.RunE1SecurityMatrix()
		if err != nil {
			return err
		}
		report.E1 = r
	}
	if runAll || *suite == "e2" {
		fmt.Fprintln(os.Stderr, "[bench] Running E2: Payload-Size Microbenchmark Breakdown...")
		r, err := bench.RunE2PayloadBreakdown(*e2Iters)
		if err != nil {
			return err
		}
		report.E2 = r
	}
	if runAll || *suite == "e3" {
		fmt.Fprintf(os.Stderr, "[bench] Running E3: TPM Primitive Comparison (allow-hw=%v)...\n", *allowHW)
		r, err := bench.RunE3TPMComparison(*e3SWIters, *e3HWIters, *allowHW, *hwDev)
		if err != nil {
			return err
		}
		report.E3 = r
	}
	if runAll || *suite == "e4" {
		fmt.Fprintln(os.Stderr, "[bench] Running E4: Epoch Cadence Trade-Off (K=1,5,10,25)...")
		r, err := bench.RunE4EpochTradeoff(*e4Turns)
		if err != nil {
			return err
		}
		report.E4 = r
	}
	if runAll || *suite == "e5" {
		fmt.Fprintln(os.Stderr, "[bench] Running E5: Baseline Comparison...")
		r, err := bench.RunE5Baselines(*e5Iters)
		if err != nil {
			return err
		}
		report.E5 = r
	}

	if *outPath != "" {
		if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
			return err
		}
		raw, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "[bench] Saved results -> %s\n", *outPath)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	fmt.Printf("Benchmarks complete (suite=%s) -> %s\n", *suite, *outPath)
	return nil
}
