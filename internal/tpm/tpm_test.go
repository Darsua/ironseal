package tpm

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/google/go-tpm/tpm2"

	"github.com/Darsua/ironseal/internal/crypto"
)

func TestSWTPMMonotonicCounterAndPolicyNV(t *testing.T) {
	inst, err := StartSWTPM(t.TempDir())
	if err != nil {
		t.Fatalf("start swtpm: %v", err)
	}
	defer inst.Stop()

	b, err := OpenSWTPMSocket(inst.ServerSock)
	if err != nil {
		t.Fatalf("open swtpm: %v", err)
	}
	defer b.Close()

	const nvIdx uint32 = 0x01800010
	nvAuth := bytes.Repeat([]byte{0xA1}, 32)
	campAuth := bytes.Repeat([]byte{0xB2}, 32)

	baseCtr, nvName, nvPubRaw, err := b.DefineCounter(nvIdx, nvAuth)
	if err != nil {
		t.Fatalf("DefineCounter: %v", err)
	}
	if baseCtr != 1 {
		t.Fatalf("expected initial baseCtr=1, got %d", baseCtr)
	}

	payload := bytes.Repeat([]byte{0x42}, crypto.SealedPayloadSize)
	pubRaw, privRaw, err := b.SealEpoch(crypto.ModePolicyNV, nvIdx, nvName, baseCtr, campAuth, payload)
	if err != nil {
		t.Fatalf("SealEpoch: %v", err)
	}

	// 1. Valid unseal at ctr == 1 with EncryptOut must succeed.
	got, err := b.UnsealEpoch(crypto.ModePolicyNV, nvIdx, nvName, baseCtr, nvAuth, campAuth, pubRaw, privRaw)
	if err != nil {
		t.Fatalf("UnsealEpoch(valid): %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("unsealed payload mismatch")
	}

	// 2. Wrong campAuth must fail.
	badAuth := bytes.Repeat([]byte{0xFF}, 32)
	if _, err := b.UnsealEpoch(crypto.ModePolicyNV, nvIdx, nvName, baseCtr, nvAuth, badAuth, pubRaw, privRaw); err == nil {
		t.Fatalf("expected failure with wrong campAuth")
	}

	// 3. Direct password unseal (bypassing PolicyNV) must fail because UserWithAuth=false!
	pub2b, _ := tpm2.Unmarshal[tpm2.TPM2BPublic](pubRaw)
	priv2b, _ := tpm2.Unmarshal[tpm2.TPM2BPrivate](privRaw)
	loadRsp, err := tpm2.Load{
		ParentHandle: tpm2.NamedHandle{Handle: b.srkHandle, Name: b.srkName},
		InPrivate:    *priv2b,
		InPublic:     *pub2b,
	}.Execute(b.t)
	if err != nil {
		t.Fatalf("raw load: %v", err)
	}
	_, bypassErr := tpm2.Unseal{
		ItemHandle: tpm2.AuthHandle{
			Handle: loadRsp.ObjectHandle,
			Name:   loadRsp.Name,
			Auth:   tpm2.PasswordAuth(campAuth),
		},
	}.Execute(b.t)
	b.flush(loadRsp.ObjectHandle)
	if bypassErr == nil {
		t.Fatalf("CRITICAL: plain password bypassed PolicyNV!")
	}

	// 4. Advance counter 1 -> 2; stale sealed blob MUST fail hardware PolicyNV!
	if err := b.IncrementCounter(nvIdx, nvAuth); err != nil {
		t.Fatalf("IncrementCounter: %v", err)
	}
	if _, err := b.UnsealEpoch(crypto.ModePolicyNV, nvIdx, nvName, baseCtr, nvAuth, campAuth, pubRaw, privRaw); err == nil {
		t.Fatalf("expected hardware PolicyNV rejection after counter increment")
	}

	// 5. Restricted AK + NVCertify + offline VerifyNVCert.
	akAuth := bytes.Repeat([]byte{0xC3}, 32)
	akPubRaw, akPrivRaw, err := b.CreateRestrictedAK(akAuth)
	if err != nil {
		t.Fatalf("CreateRestrictedAK: %v", err)
	}
	var tip, nonce [32]byte
	copy(tip[:], bytes.Repeat([]byte{0x77}, 32))
	copy(nonce[:], bytes.Repeat([]byte{0x88}, 32))
	qd := crypto.ComputeCertQualifyingData(tip, nonce)

	attestRaw, sigRaw, err := b.CertifyNV(nvIdx, nvName, nvAuth, akPubRaw, akPrivRaw, akAuth, qd)
	if err != nil {
		t.Fatalf("CertifyNV: %v", err)
	}
	if err := VerifyNVCert(akPubRaw, nvPubRaw, attestRaw, sigRaw, qd, 2); err != nil {
		t.Fatalf("VerifyNVCert(valid): %v", err)
	}
	// Wrong expected counter must fail
	if err := VerifyNVCert(akPubRaw, nvPubRaw, attestRaw, sigRaw, qd, 1); err == nil {
		t.Fatalf("expected VerifyNVCert failure on stale counter")
	}
	// Wrong nonce / qualifyingData must fail
	badQD := qd
	badQD[0] ^= 1
	if err := VerifyNVCert(akPubRaw, nvPubRaw, attestRaw, sigRaw, badQD, 2); err == nil {
		t.Fatalf("expected VerifyNVCert failure on mismatched qualifyingData")
	}

	// 6. Undefine + Redefine NV index must preserve maxCount monotonicity (2 -> 3)!
	if err := b.UndefineCounter(nvIdx); err != nil {
		t.Fatalf("UndefineCounter: %v", err)
	}
	newCtr, _, _, err := b.DefineCounter(nvIdx, nvAuth)
	if err != nil {
		t.Fatalf("re-DefineCounter: %v", err)
	}
	if newCtr <= 2 {
		t.Fatalf("maxCount monotonicity broken: got %d after ctr=2", newCtr)
	}

	// 7. Persistence across swtpm restart
	_ = b.Close()
	if err := inst.Restart(); err != nil {
		t.Fatalf("restart swtpm: %v", err)
	}
	b2, err := OpenSWTPMSocket(inst.ServerSock)
	if err != nil {
		t.Fatalf("reopen swtpm: %v", err)
	}
	defer b2.Close()
	gotCtr, err := b2.ReadCounter(nvIdx, nvAuth)
	if err != nil {
		t.Fatalf("ReadCounter after restart: %v", err)
	}
	if gotCtr != newCtr {
		t.Fatalf("counter lost across restart: got %d want %d", gotCtr, newCtr)
	}

	// 8. TPM2_Clear rotates SPS -> SRK changes -> old sealed blobs become permanently unrecoverable!
	nvName2, _, _ := b2.ReadNVPublic(nvIdx)
	pub3, priv3, err := b2.SealEpoch(crypto.ModePolicyNV, nvIdx, nvName2, gotCtr, campAuth, payload)
	if err != nil {
		t.Fatalf("SealEpoch before clear: %v", err)
	}
	if err := b2.ClearTPM(); err != nil {
		t.Fatalf("ClearTPM: %v", err)
	}
	// Recreating NV index after clear starts at 1, but old sealed blob cannot even Load under new SRK.
	cAfterClear, nAfterClear, _, err := b2.DefineCounter(nvIdx, nvAuth)
	if err != nil {
		t.Fatalf("DefineCounter after clear: %v", err)
	}
	if _, err := b2.UnsealEpoch(crypto.ModePolicyNV, nvIdx, nAfterClear, cAfterClear, nvAuth, campAuth, pub3, priv3); err == nil {
		t.Fatalf("CRITICAL: old sealed blob unsealed after TPM2_Clear!")
	}
}

func TestVerifyNVCertRejectsOrdinaryNVIndex(t *testing.T) {
	inst, err := StartSWTPM(t.TempDir())
	if err != nil {
		t.Fatalf("start swtpm: %v", err)
	}
	defer inst.Stop()

	b, err := OpenSWTPMSocket(inst.ServerSock)
	if err != nil {
		t.Fatalf("open swtpm: %v", err)
	}
	defer b.Close()

	const ordIdx uint32 = 0x01800099
	nvAuth := []byte("ordpass")
	akAuth := []byte("akpass")

	// Define a MUTABLE ordinary NV space (NOT a counter) and write 8 bytes = 1.
	nvPub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMHandle(ordIdx),
		NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{
			AuthWrite: true,
			AuthRead:  true,
			NoDA:      true,
			NT:        tpm2.TPMNTOrdinary,
		},
		DataSize: 8,
	}
	if _, err := (tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		Auth:       tpm2.TPM2BAuth{Buffer: nvAuth},
		PublicInfo: tpm2.New2B(nvPub),
	}).Execute(b.t); err != nil {
		t.Fatalf("define ordinary NV: %v", err)
	}
	nvName, _, _ := b.ReadNVPublic(ordIdx)
	var val [8]byte
	binary.BigEndian.PutUint64(val[:], 1)
	if _, err := (tpm2.NVWrite{
		AuthHandle: tpm2.AuthHandle{
			Handle: tpm2.TPMHandle(ordIdx),
			Name:   tpm2.TPM2BName{Buffer: nvName},
			Auth:   tpm2.PasswordAuth(nvAuth),
		},
		NVIndex: tpm2.NamedHandle{Handle: tpm2.TPMHandle(ordIdx), Name: tpm2.TPM2BName{Buffer: nvName}},
		Data:    tpm2.TPM2BMaxNVBuffer{Buffer: val[:]},
	}).Execute(b.t); err != nil {
		t.Fatalf("write ordinary NV: %v", err)
	}
	nvName, nvPubRaw, err := b.ReadNVPublic(ordIdx)
	if err != nil {
		t.Fatalf("ReadNVPublic: %v", err)
	}

	akPubRaw, akPrivRaw, err := b.CreateRestrictedAK(akAuth)
	if err != nil {
		t.Fatalf("CreateRestrictedAK: %v", err)
	}
	var qd [32]byte
	attestRaw, sigRaw, err := b.CertifyNV(ordIdx, nvName, nvAuth, akPubRaw, akPrivRaw, akAuth, qd)
	if err != nil {
		t.Fatalf("CertifyNV on ordinary index: %v", err)
	}

	// VerifyNVCert MUST reject mutable ordinary NV index!
	if err := VerifyNVCert(akPubRaw, nvPubRaw, attestRaw, sigRaw, qd, 1); err == nil {
		t.Fatalf("CRITICAL: VerifyNVCert accepted a mutable TPM_NT_ORDINARY index!")
	}
}
