package tpm

import "errors"

var (
	ErrHardwareClearForbidden = errors.New("TPM2_Clear is forbidden on hardware TPM devices")
	ErrNVIndexInUse           = errors.New("NV index already exists")
	ErrCounterOverflow        = errors.New("monotonic counter overflow")
	ErrCertVerification       = errors.New("NV attestation certificate verification failed")
)

// Backend abstracts TPM 2.0 operations across swtpm, Linux /dev/tpmrm0, and mock baselines.
type Backend interface {
	Name() string
	IsHardware() bool
	GetRandom(n int) ([]byte, error)
	IsNVIndexFree(nvIndex uint32) (bool, error)
	DefineCounter(nvIndex uint32, nvAuth []byte) (baseCtr uint64, nvName []byte, nvPubRaw []byte, err error)
	IncrementCounter(nvIndex uint32, nvAuth []byte) error
	ReadCounter(nvIndex uint32, nvAuth []byte) (uint64, error)
	ReadNVPublic(nvIndex uint32) (nvName []byte, nvPubRaw []byte, err error)
	UndefineCounter(nvIndex uint32) error
	ClearTPM() error
	CreateRestrictedAK(akAuth []byte) (akPubRaw, akPrivRaw []byte, err error)
	SealEpoch(mode uint8, nvIndex uint32, nvName []byte, targetCtr uint64, campAuth []byte, payload []byte) (pubRaw, privRaw []byte, err error)
	UnsealEpoch(mode uint8, nvIndex uint32, nvName []byte, expectedCtr uint64, nvAuth, campAuth []byte, pubRaw, privRaw []byte) ([]byte, error)
	CertifyNV(nvIndex uint32, nvName, nvAuth []byte, akPubRaw, akPrivRaw, akAuth []byte, qualifyingData [32]byte) (attestRaw, sigRaw []byte, err error)
	Close() error
}
