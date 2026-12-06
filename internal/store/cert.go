package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/Darsua/ironseal/internal/crypto"
	"github.com/Darsua/ironseal/internal/tpm"
)

// CertBundle is a self-contained offline-verifiable Ironman completion attestation.
type CertBundle struct {
	CampaignID  string `json:"campaign_id"`
	NVIndex     uint32 `json:"nv_index"`
	NVName      string `json:"nv_name"`
	NVPublic    string `json:"nv_public"`
	BaseCtr     uint64 `json:"base_ctr"`
	EpochK      uint32 `json:"epoch_k"`
	AlgID       uint8  `json:"alg_id"`
	Mode        uint8  `json:"mode"`
	GenesisHash string `json:"genesis_hash"`
	AKPub       string `json:"ak_pub"`
	Seq         uint64 `json:"seq"`
	Ctr         uint64 `json:"ctr"`
	ChainTip    string `json:"chain_tip"`
	Nonce       string `json:"nonce"`
	Attest      string `json:"attest"`
	Signature   string `json:"signature"`
}

func (s *Session) Certify(nonce [32]byte) (*CertBundle, error) {
	qd := crypto.ComputeCertQualifyingData(s.tipHash, nonce)
	attestRaw, sigRaw, err := s.backend.CertifyNV(
		s.meta.nvIndex, s.meta.nvName, s.meta.nvAuth,
		s.meta.akPub, s.meta.akPriv, s.meta.akAuth, qd,
	)
	if err != nil {
		return nil, err
	}
	return &CertBundle{
		CampaignID:  hex.EncodeToString(s.meta.campaignID[:]),
		NVIndex:     s.meta.nvIndex,
		NVName:      hex.EncodeToString(s.meta.nvName),
		NVPublic:    hex.EncodeToString(s.meta.nvPublic),
		BaseCtr:     s.meta.baseCtr,
		EpochK:      s.meta.epochK,
		AlgID:       s.meta.algID,
		Mode:        s.meta.mode,
		GenesisHash: hex.EncodeToString(s.meta.genesisHash[:]),
		AKPub:       hex.EncodeToString(s.meta.akPub),
		Seq:         s.seq,
		Ctr:         s.ctr,
		ChainTip:    hex.EncodeToString(s.tipHash[:]),
		Nonce:       hex.EncodeToString(nonce[:]),
		Attest:      hex.EncodeToString(attestRaw),
		Signature:   hex.EncodeToString(sigRaw),
	}, nil
}

func WriteCertBundle(path string, b *CertBundle) error {
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw, 0o644)
}

func ReadCertBundle(path string) (*CertBundle, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b CertBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	return &b, nil
}

// VerifyCertBundle performs pure offline verification (zero TPM access required).
func VerifyCertBundle(b *CertBundle, chainLogPath string, expectedNonce [32]byte) error {
	cidBytes, err := hex.DecodeString(b.CampaignID)
	if err != nil || len(cidBytes) != 16 {
		return fmt.Errorf("%w: invalid campaign_id", tpm.ErrCertVerification)
	}
	var cid [16]byte
	copy(cid[:], cidBytes)

	nvName, err := hex.DecodeString(b.NVName)
	if err != nil {
		return err
	}
	nvPubRaw, err := hex.DecodeString(b.NVPublic)
	if err != nil {
		return err
	}
	akPubRaw, err := hex.DecodeString(b.AKPub)
	if err != nil {
		return err
	}
	attestRaw, err := hex.DecodeString(b.Attest)
	if err != nil {
		return err
	}
	sigRaw, err := hex.DecodeString(b.Signature)
	if err != nil {
		return err
	}
	tipBytes, err := hex.DecodeString(b.ChainTip)
	if err != nil || len(tipBytes) != 32 {
		return fmt.Errorf("%w: invalid chain_tip", tpm.ErrCertVerification)
	}
	var tip [32]byte
	copy(tip[:], tipBytes)

	// 1. Recompute canonical H_0 from certified parameters (including AK pub hash and NV name).
	expectedH0 := crypto.ComputeGenesisHash(crypto.GenesisParams{
		CampaignID: cid,
		NVIndex:    b.NVIndex,
		NVName:     nvName,
		BaseCtr:    b.BaseCtr,
		EpochK:     b.EpochK,
		AlgID:      b.AlgID,
		Mode:       b.Mode,
		AKPubHash:  sha256.Sum256(akPubRaw),
	})

	// 2. Walk chain.log from H_0 to tip and confirm seq, ctr, and H_N match.
	rawLog, err := os.ReadFile(chainLogPath)
	if err != nil {
		return fmt.Errorf("read chain.log: %w", err)
	}
	h0Log, recs, tornTail, err := crypto.ParseChainLog(rawLog)
	if err != nil {
		return err
	}
	if tornTail != 0 {
		return fmt.Errorf("%w: chain.log has torn tail (%d bytes)", crypto.ErrChainBroken, tornTail)
	}
	if !crypto.Equal32(h0Log, expectedH0) {
		return fmt.Errorf("%w: chain.log H_0 does not match recomputed genesis", crypto.ErrChainBroken)
	}
	if err := crypto.VerifyChain(h0Log, cid, b.BaseCtr, b.EpochK, recs); err != nil {
		return err
	}
	if len(recs) == 0 || uint64(len(recs)) != b.Seq {
		return fmt.Errorf("%w: chain length %d != certified seq %d", tpm.ErrCertVerification, len(recs), b.Seq)
	}
	last := recs[len(recs)-1]
	if last.Ctr != b.Ctr || !crypto.Equal32(last.EntryHash, tip) {
		return fmt.Errorf("%w: chain tip does not match certified ctr/hash", tpm.ErrCertVerification)
	}

	// 3. Verify TPM2_NV_Certify signature, TPMS_ATTEST magic/type/qualifyingData, and TPMS_NV_PUBLIC attributes.
	expectedQD := crypto.ComputeCertQualifyingData(tip, expectedNonce)
	return tpm.VerifyNVCert(akPubRaw, nvPubRaw, attestRaw, sigRaw, expectedQD, last.Ctr)
}
