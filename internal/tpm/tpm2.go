package tpm

import (
	"encoding/binary"
	"fmt"
	"math"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"

	"github.com/Darsua/ironseal/internal/crypto"
)

// TPM2Backend talks directly to a TPM 2.0 via Unix socket (swtpm) or /dev/tpmrm0.
type TPM2Backend struct {
	name       string
	isHardware bool
	t          transport.TPMCloser
	srkHandle  tpm2.TPMHandle
	srkName    tpm2.TPM2BName
	srkPub     tpm2.TPMTPublic
}

func OpenSWTPMSocket(sockPath string) (*TPM2Backend, error) {
	rwc, err := linuxudstpm.Open(sockPath)
	if err != nil {
		return nil, fmt.Errorf("open swtpm socket %s: %w", sockPath, err)
	}
	return newTPM2Backend("swtpm", false, rwc)
}

func OpenHardwareTPM(devPath string) (*TPM2Backend, error) {
	if devPath == "" {
		devPath = "/dev/tpmrm0"
	}
	rwc, err := linuxtpm.Open(devPath)
	if err != nil {
		return nil, fmt.Errorf("open hardware TPM %s: %w", devPath, err)
	}
	return newTPM2Backend("hw-tpm", true, rwc)
}

func newTPM2Backend(name string, isHW bool, t transport.TPMCloser) (*TPM2Backend, error) {
	b := &TPM2Backend{
		name:       name,
		isHardware: isHW,
		t:          t,
	}
	if err := b.initSRK(); err != nil {
		_ = t.Close()
		return nil, err
	}
	return b, nil
}

func (b *TPM2Backend) initSRK() error {
	rsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(b.t)
	if err != nil {
		return fmt.Errorf("create primary SRK: %w", err)
	}
	pub, err := rsp.OutPublic.Contents()
	if err != nil {
		b.flush(rsp.ObjectHandle)
		return fmt.Errorf("decode SRK public: %w", err)
	}
	b.srkHandle = rsp.ObjectHandle
	b.srkName = rsp.Name
	b.srkPub = *pub
	return nil
}

func (b *TPM2Backend) flush(h tpm2.TPMHandle) {
	if h == 0 {
		return
	}
	_, _ = tpm2.FlushContext{FlushHandle: h}.Execute(b.t)
}

func (b *TPM2Backend) Name() string     { return b.name }
func (b *TPM2Backend) IsHardware() bool { return b.isHardware }

func (b *TPM2Backend) Close() error {
	if b.srkHandle != 0 {
		b.flush(b.srkHandle)
		b.srkHandle = 0
	}
	if b.t != nil {
		return b.t.Close()
	}
	return nil
}

func (b *TPM2Backend) GetRandom(n int) ([]byte, error) {
	if n <= 0 || n > 64 {
		return nil, fmt.Errorf("invalid GetRandom size %d", n)
	}
	rsp, err := tpm2.GetRandom{BytesRequested: uint16(n)}.Execute(b.t)
	if err != nil {
		return nil, fmt.Errorf("TPM2_GetRandom: %w", err)
	}
	return append([]byte(nil), rsp.RandomBytes.Buffer...), nil
}

func (b *TPM2Backend) IsNVIndexFree(nvIndex uint32) (bool, error) {
	rsp, err := tpm2.GetCapability{
		Capability:    tpm2.TPMCapHandles,
		Property:      nvIndex,
		PropertyCount: 1,
	}.Execute(b.t)
	if err != nil {
		return false, fmt.Errorf("TPM2_GetCapability: %w", err)
	}
	handles, err := rsp.CapabilityData.Data.Handles()
	if err != nil {
		return false, fmt.Errorf("decode capability handles: %w", err)
	}
	for _, h := range handles.Handle {
		if uint32(h) == nvIndex {
			return false, nil
		}
	}
	return true, nil
}

func (b *TPM2Backend) DefineCounter(nvIndex uint32, nvAuth []byte) (uint64, []byte, []byte, error) {
	free, err := b.IsNVIndexFree(nvIndex)
	if err != nil {
		return 0, nil, nil, err
	}
	if !free {
		return 0, nil, nil, fmt.Errorf("%w: 0x%08x", ErrNVIndexInUse, nvIndex)
	}

	nvPub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMHandle(nvIndex),
		NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{
			AuthWrite: true,
			AuthRead:  true,
			NoDA:      true,
			Orderly:   false, // Synchronous NV commit; prevents power-cut counter rollback
			NT:        tpm2.TPMNTCounter,
		},
		DataSize: 8,
	}

	// Encrypt nvAuth in transit using an SRK-salted AES-128-CFB HMAC session.
	_, err = tpm2.NVDefineSpace{
		AuthHandle: tpm2.AuthHandle{
			Handle: tpm2.TPMRHOwner,
			Auth: tpm2.HMAC(
				tpm2.TPMAlgSHA256, 16,
				tpm2.Salted(b.srkHandle, b.srkPub),
				tpm2.AESEncryption(128, tpm2.EncryptIn),
			),
		},
		Auth:       tpm2.TPM2BAuth{Buffer: nvAuth},
		PublicInfo: tpm2.New2B(nvPub),
	}.Execute(b.t)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("TPM2_NV_DefineSpace(0x%08x): %w", nvIndex, err)
	}

	// Perform initial increment so TPMA_NV_WRITTEN=1 and counter initializes to maxCount+1.
	if err := b.IncrementCounter(nvIndex, nvAuth); err != nil {
		_ = b.UndefineCounter(nvIndex)
		return 0, nil, nil, fmt.Errorf("initial counter increment: %w", err)
	}

	nvName, nvPubRaw, err := b.ReadNVPublic(nvIndex)
	if err != nil {
		return 0, nil, nil, err
	}
	baseCtr, err := b.ReadCounter(nvIndex, nvAuth)
	if err != nil {
		return 0, nil, nil, err
	}
	return baseCtr, nvName, nvPubRaw, nil
}

func (b *TPM2Backend) ReadNVPublic(nvIndex uint32) ([]byte, []byte, error) {
	rsp, err := tpm2.NVReadPublic{
		NVIndex: tpm2.TPMHandle(nvIndex),
	}.Execute(b.t)
	if err != nil {
		return nil, nil, fmt.Errorf("TPM2_NV_ReadPublic(0x%08x): %w", nvIndex, err)
	}
	pub, err := rsp.NVPublic.Contents()
	if err != nil {
		return nil, nil, fmt.Errorf("decode NVPublic: %w", err)
	}
	return append([]byte(nil), rsp.NVName.Buffer...), tpm2.Marshal(*pub), nil
}

func (b *TPM2Backend) IncrementCounter(nvIndex uint32, nvAuth []byte) error {
	nvName, _, err := b.ReadNVPublic(nvIndex)
	if err != nil {
		return err
	}
	nvHandle := tpm2.NamedHandle{
		Handle: tpm2.TPMHandle(nvIndex),
		Name:   tpm2.TPM2BName{Buffer: nvName},
	}
	_, err = tpm2.NVIncrement{
		AuthHandle: tpm2.AuthHandle{
			Handle: nvHandle.Handle,
			Name:   nvHandle.Name,
			Auth:   tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.Auth(nvAuth)),
		},
		NVIndex: nvHandle,
	}.Execute(b.t)
	if err != nil {
		return fmt.Errorf("TPM2_NV_Increment(0x%08x): %w", nvIndex, err)
	}
	return nil
}

func (b *TPM2Backend) ReadCounter(nvIndex uint32, nvAuth []byte) (uint64, error) {
	nvName, _, err := b.ReadNVPublic(nvIndex)
	if err != nil {
		return 0, err
	}
	nvHandle := tpm2.NamedHandle{
		Handle: tpm2.TPMHandle(nvIndex),
		Name:   tpm2.TPM2BName{Buffer: nvName},
	}
	rsp, err := tpm2.NVRead{
		AuthHandle: tpm2.AuthHandle{
			Handle: nvHandle.Handle,
			Name:   nvHandle.Name,
			Auth:   tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.Auth(nvAuth)),
		},
		NVIndex: nvHandle,
		Size:    8,
		Offset:  0,
	}.Execute(b.t)
	if err != nil {
		return 0, fmt.Errorf("TPM2_NV_Read(0x%08x): %w", nvIndex, err)
	}
	if len(rsp.Data.Buffer) != 8 {
		return 0, fmt.Errorf("unexpected counter width %d", len(rsp.Data.Buffer))
	}
	ctr := binary.BigEndian.Uint64(rsp.Data.Buffer)
	if ctr == math.MaxUint64 {
		return 0, ErrCounterOverflow
	}
	return ctr, nil
}

func (b *TPM2Backend) UndefineCounter(nvIndex uint32) error {
	nvName, _, err := b.ReadNVPublic(nvIndex)
	if err != nil {
		return err
	}
	_, err = tpm2.NVUndefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex: tpm2.NamedHandle{
			Handle: tpm2.TPMHandle(nvIndex),
			Name:   tpm2.TPM2BName{Buffer: nvName},
		},
	}.Execute(b.t)
	if err != nil {
		return fmt.Errorf("TPM2_NV_UndefineSpace(0x%08x): %w", nvIndex, err)
	}
	return nil
}

func (b *TPM2Backend) ClearTPM() error {
	if b.isHardware {
		return ErrHardwareClearForbidden
	}
	if b.srkHandle != 0 {
		b.flush(b.srkHandle)
		b.srkHandle = 0
	}
	if _, err := (tpm2.Clear{AuthHandle: tpm2.TPMRHLockout}).Execute(b.t); err != nil {
		return fmt.Errorf("TPM2_Clear: %w", err)
	}
	return b.initSRK()
}

func (b *TPM2Backend) CreateRestrictedAK(akAuth []byte) ([]byte, []byte, error) {
	akTemplate := tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			NoDA:                true,
			Restricted:          true,
			SignEncrypt:         true,
		},
		Parameters: tpm2.NewTPMUPublicParms(
			tpm2.TPMAlgECC,
			&tpm2.TPMSECCParms{
				Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
				Scheme: tpm2.TPMTECCScheme{
					Scheme: tpm2.TPMAlgECDSA,
					Details: tpm2.NewTPMUAsymScheme(
						tpm2.TPMAlgECDSA,
						&tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256},
					),
				},
				CurveID: tpm2.TPMECCNistP256,
			},
		),
	}

	rsp, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{
			Handle: b.srkHandle,
			Name:   b.srkName,
			Auth: tpm2.HMAC(
				tpm2.TPMAlgSHA256, 16,
				tpm2.Salted(b.srkHandle, b.srkPub),
				tpm2.AESEncryption(128, tpm2.EncryptIn),
			),
		},
		InSensitive: tpm2.TPM2BSensitiveCreate{
			Sensitive: &tpm2.TPMSSensitiveCreate{
				UserAuth: tpm2.TPM2BAuth{Buffer: akAuth},
			},
		},
		InPublic: tpm2.New2B(akTemplate),
	}.Execute(b.t)
	if err != nil {
		return nil, nil, fmt.Errorf("TPM2_Create(AK): %w", err)
	}
	return tpm2.Marshal(rsp.OutPublic), tpm2.Marshal(rsp.OutPrivate), nil
}

func computeSealPolicyDigest(mode uint8, nvIndex uint32, nvName []byte, targetCtr uint64) ([]byte, error) {
	pc, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
	if err != nil {
		return nil, err
	}
	if mode == crypto.ModePolicyNV {
		var opB [8]byte
		binary.BigEndian.PutUint64(opB[:], targetCtr)
		err = (tpm2.PolicyNV{
			NVIndex: tpm2.NamedHandle{
				Handle: tpm2.TPMHandle(nvIndex),
				Name:   tpm2.TPM2BName{Buffer: nvName},
			},
			OperandB:  tpm2.TPM2BOperand{Buffer: opB[:]},
			Offset:    0,
			Operation: tpm2.TPMEOEq,
		}).Update(pc)
		if err != nil {
			return nil, err
		}
	}
	if err := (tpm2.PolicyAuthValue{}).Update(pc); err != nil {
		return nil, err
	}
	return append([]byte(nil), pc.Hash().Digest...), nil
}

func (b *TPM2Backend) SealEpoch(mode uint8, nvIndex uint32, nvName []byte, targetCtr uint64, campAuth []byte, payload []byte) ([]byte, []byte, error) {
	policyDigest, err := computeSealPolicyDigest(mode, nvIndex, nvName, targetCtr)
	if err != nil {
		return nil, nil, fmt.Errorf("compute policy digest: %w", err)
	}

	sealTemplate := tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgKeyedHash,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:     true,
			FixedParent:  true,
			UserWithAuth: false, // Mandatory: prevents plain campAuth from bypassing PolicyNV!
			NoDA:         true,
		},
		AuthPolicy: tpm2.TPM2BDigest{Buffer: policyDigest},
	}

	rsp, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{
			Handle: b.srkHandle,
			Name:   b.srkName,
			Auth: tpm2.HMAC(
				tpm2.TPMAlgSHA256, 16,
				tpm2.Salted(b.srkHandle, b.srkPub),
				tpm2.AESEncryption(128, tpm2.EncryptIn),
			),
		},
		InSensitive: tpm2.TPM2BSensitiveCreate{
			Sensitive: &tpm2.TPMSSensitiveCreate{
				UserAuth: tpm2.TPM2BAuth{Buffer: campAuth},
				Data:     tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: payload}),
			},
		},
		InPublic: tpm2.New2B(sealTemplate),
	}.Execute(b.t)
	if err != nil {
		return nil, nil, fmt.Errorf("TPM2_Create(SealEpoch): %w", err)
	}
	return tpm2.Marshal(rsp.OutPublic), tpm2.Marshal(rsp.OutPrivate), nil
}

func (b *TPM2Backend) UnsealEpoch(mode uint8, nvIndex uint32, nvName []byte, expectedCtr uint64, nvAuth, campAuth []byte, pubRaw, privRaw []byte) ([]byte, error) {
	pub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](pubRaw)
	if err != nil {
		return nil, fmt.Errorf("unmarshal sealed pub: %w", err)
	}
	priv, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](privRaw)
	if err != nil {
		return nil, fmt.Errorf("unmarshal sealed priv: %w", err)
	}

	loadRsp, err := tpm2.Load{
		ParentHandle: tpm2.NamedHandle{Handle: b.srkHandle, Name: b.srkName},
		InPrivate:    *priv,
		InPublic:     *pub,
	}.Execute(b.t)
	if err != nil {
		return nil, fmt.Errorf("TPM2_Load(SealedEpoch): %w", err)
	}
	defer b.flush(loadRsp.ObjectHandle)

	var opB [8]byte
	binary.BigEndian.PutUint64(opB[:], expectedCtr)
	nvHandle := tpm2.NamedHandle{
		Handle: tpm2.TPMHandle(nvIndex),
		Name:   tpm2.TPM2BName{Buffer: nvName},
	}

	policyCB := func(t transport.TPM, sess tpm2.TPMISHPolicy, _ tpm2.TPM2BNonce) error {
		if mode == crypto.ModePolicyNV {
			_, err := tpm2.PolicyNV{
				AuthHandle: tpm2.AuthHandle{
					Handle: nvHandle.Handle,
					Name:   nvHandle.Name,
					Auth:   tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.Auth(nvAuth)),
				},
				NVIndex:       nvHandle,
				PolicySession: sess,
				OperandB:      tpm2.TPM2BOperand{Buffer: opB[:]},
				Offset:        0,
				Operation:     tpm2.TPMEOEq,
			}.Execute(t)
			if err != nil {
				return fmt.Errorf("TPM2_PolicyNV(ctr=%d): %w", expectedCtr, err)
			}
		}
		if _, err := (tpm2.PolicyAuthValue{PolicySession: sess}).Execute(t); err != nil {
			return fmt.Errorf("TPM2_PolicyAuthValue: %w", err)
		}
		return nil
	}

	unsealRsp, err := tpm2.Unseal{
		ItemHandle: tpm2.AuthHandle{
			Handle: loadRsp.ObjectHandle,
			Name:   loadRsp.Name,
			Auth: tpm2.Policy(
				tpm2.TPMAlgSHA256, 16, policyCB,
				tpm2.Auth(campAuth),
				tpm2.Salted(b.srkHandle, b.srkPub),
				tpm2.AESEncryption(128, tpm2.EncryptOut),
			),
		},
	}.Execute(b.t)
	if err != nil {
		return nil, fmt.Errorf("TPM2_Unseal: %w", err)
	}
	return append([]byte(nil), unsealRsp.OutData.Buffer...), nil
}

func (b *TPM2Backend) CertifyNV(nvIndex uint32, nvName, nvAuth []byte, akPubRaw, akPrivRaw, akAuth []byte, qualifyingData [32]byte) ([]byte, []byte, error) {
	akPub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](akPubRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("unmarshal AK pub: %w", err)
	}
	akPriv, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](akPrivRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("unmarshal AK priv: %w", err)
	}

	loadRsp, err := tpm2.Load{
		ParentHandle: tpm2.NamedHandle{Handle: b.srkHandle, Name: b.srkName},
		InPrivate:    *akPriv,
		InPublic:     *akPub,
	}.Execute(b.t)
	if err != nil {
		return nil, nil, fmt.Errorf("TPM2_Load(AK): %w", err)
	}
	defer b.flush(loadRsp.ObjectHandle)

	nvHandle := tpm2.NamedHandle{
		Handle: tpm2.TPMHandle(nvIndex),
		Name:   tpm2.TPM2BName{Buffer: nvName},
	}

	rsp, err := tpm2.NVCertify{
		SignHandle: tpm2.AuthHandle{
			Handle: loadRsp.ObjectHandle,
			Name:   loadRsp.Name,
			Auth:   tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.Auth(akAuth)),
		},
		AuthHandle: tpm2.AuthHandle{
			Handle: nvHandle.Handle,
			Name:   nvHandle.Name,
			Auth:   tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.Auth(nvAuth)),
		},
		NVIndex:        nvHandle,
		QualifyingData: tpm2.TPM2BData{Buffer: qualifyingData[:]},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		Size:           8,
		Offset:         0,
	}.Execute(b.t)
	if err != nil {
		return nil, nil, fmt.Errorf("TPM2_NV_Certify: %w", err)
	}
	return append([]byte(nil), rsp.CertifyInfo.Bytes()...), tpm2.Marshal(rsp.Signature), nil
}
