package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	AlgXChaCha20Poly1305 uint8 = 1
	AlgAES256GCM         uint8 = 2

	ModeSoftware uint8 = 1 // Mode A: static sealed key + software counter check
	ModePolicyNV uint8 = 2 // Mode B: per-epoch hardware PolicyNV sealing

	FlagCheckpoint uint8 = 1 << 0
	FlagPolicyNV   uint8 = 1 << 1

	SealedPayloadSize = 98 // 32 + 16 + 32 + 8 + 4 + 4 + 1 + 1 <= 128B TPM MAX_SYM_DATA
)

var (
	ErrUnsupportedAlg   = errors.New("unsupported AEAD algorithm")
	ErrUnsupportedMode  = errors.New("unsupported protection mode")
	ErrInvalidSealed    = errors.New("invalid sealed payload")
	ErrDecryptFailed    = errors.New("AEAD authentication failed")
	ErrCommitMismatch   = errors.New("state commitment mismatch")
	ErrChainBroken      = errors.New("hash chain verification failed")
	ErrCounterViolation = errors.New("epoch counter cadence violation")
)

func AlgName(algID uint8) string {
	switch algID {
	case AlgXChaCha20Poly1305:
		return "xchacha20-poly1305"
	case AlgAES256GCM:
		return "aes-256-gcm"
	default:
		return fmt.Sprintf("unknown(%d)", algID)
	}
}

func ParseAlg(name string) (uint8, error) {
	switch name {
	case "xchacha20", "xchacha20-poly1305":
		return AlgXChaCha20Poly1305, nil
	case "aes-gcm", "aes-256-gcm", "aes256gcm":
		return AlgAES256GCM, nil
	default:
		return 0, fmt.Errorf("%w: %s", ErrUnsupportedAlg, name)
	}
}

func ModeName(mode uint8) string {
	switch mode {
	case ModeSoftware:
		return "software"
	case ModePolicyNV:
		return "policynv"
	default:
		return fmt.Sprintf("unknown(%d)", mode)
	}
}

func ParseMode(name string) (uint8, error) {
	switch name {
	case "software", "mode-a", "a":
		return ModeSoftware, nil
	case "policynv", "strict", "mode-b", "b":
		return ModePolicyNV, nil
	default:
		return 0, fmt.Errorf("%w: %s", ErrUnsupportedMode, name)
	}
}

func NonceSize(algID uint8) (int, error) {
	switch algID {
	case AlgXChaCha20Poly1305:
		return chacha20poly1305.NonceSizeX, nil
	case AlgAES256GCM:
		return 12, nil
	default:
		return 0, ErrUnsupportedAlg
	}
}

// SealedPayload is the 98-byte structure sealed inside every TPM SealedEpoch object.
type SealedPayload struct {
	EpochKey    [32]byte
	CampaignID  [16]byte
	GenesisHash [32]byte
	BaseCtr     uint64
	NVIndex     uint32
	EpochK      uint32
	AlgID       uint8
	Mode        uint8
}

func (p *SealedPayload) Wipe() {
	clear(p.EpochKey[:])
}

func (p SealedPayload) Marshal() []byte {
	buf := make([]byte, SealedPayloadSize)
	off := 0
	copy(buf[off:off+32], p.EpochKey[:])
	off += 32
	copy(buf[off:off+16], p.CampaignID[:])
	off += 16
	copy(buf[off:off+32], p.GenesisHash[:])
	off += 32
	binary.BigEndian.PutUint64(buf[off:off+8], p.BaseCtr)
	off += 8
	binary.BigEndian.PutUint32(buf[off:off+4], p.NVIndex)
	off += 4
	binary.BigEndian.PutUint32(buf[off:off+4], p.EpochK)
	off += 4
	buf[off] = p.AlgID
	buf[off+1] = p.Mode
	return buf
}

func UnmarshalSealedPayload(data []byte) (SealedPayload, error) {
	if len(data) != SealedPayloadSize {
		return SealedPayload{}, fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidSealed, len(data), SealedPayloadSize)
	}
	var p SealedPayload
	off := 0
	copy(p.EpochKey[:], data[off:off+32])
	off += 32
	copy(p.CampaignID[:], data[off:off+16])
	off += 16
	copy(p.GenesisHash[:], data[off:off+32])
	off += 32
	p.BaseCtr = binary.BigEndian.Uint64(data[off : off+8])
	off += 8
	p.NVIndex = binary.BigEndian.Uint32(data[off : off+4])
	off += 4
	p.EpochK = binary.BigEndian.Uint32(data[off : off+4])
	off += 4
	p.AlgID = data[off]
	p.Mode = data[off+1]
	if p.EpochK == 0 {
		return SealedPayload{}, fmt.Errorf("%w: epoch_k must be >= 1", ErrInvalidSealed)
	}
	if _, err := NonceSize(p.AlgID); err != nil {
		return SealedPayload{}, fmt.Errorf("%w: %v", ErrInvalidSealed, err)
	}
	if p.Mode != ModeSoftware && p.Mode != ModePolicyNV {
		return SealedPayload{}, fmt.Errorf("%w: invalid mode %d", ErrInvalidSealed, p.Mode)
	}
	return p, nil
}

// GenesisParams commits all immutable campaign security parameters into H_0.
type GenesisParams struct {
	CampaignID [16]byte
	NVIndex    uint32
	NVName     []byte
	BaseCtr    uint64
	EpochK     uint32
	AlgID      uint8
	Mode       uint8
	AKPubHash  [32]byte
}

func ComputeGenesisHash(p GenesisParams) [32]byte {
	h := sha256.New()
	h.Write([]byte("ironseal-gen-v1\x00"))
	h.Write(p.CampaignID[:])
	var u4 [4]byte
	var u2 [2]byte
	var u8 [8]byte
	binary.BigEndian.PutUint32(u4[:], p.NVIndex)
	h.Write(u4[:])
	binary.BigEndian.PutUint16(u2[:], uint16(len(p.NVName)))
	h.Write(u2[:])
	h.Write(p.NVName)
	binary.BigEndian.PutUint64(u8[:], p.BaseCtr)
	h.Write(u8[:])
	binary.BigEndian.PutUint32(u4[:], p.EpochK)
	h.Write(u4[:])
	h.Write([]byte{p.AlgID, p.Mode})
	h.Write(p.AKPubHash[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// DeriveSaveKeys produces domain-separated per-save AEAD and HMAC commitment keys.
func DeriveSaveKeys(epochKey [32]byte, campaignID [16]byte, algID uint8, ctr, seq uint64) (encKey [32]byte, commitKey [32]byte, err error) {
	prk, err := hkdf.Extract(sha256.New, epochKey[:], campaignID[:])
	if err != nil {
		return encKey, commitKey, err
	}
	defer clear(prk)

	var encInfo [32]byte
	copy(encInfo[0:15], "ironseal-enc-v1")
	encInfo[15] = algID
	binary.BigEndian.PutUint64(encInfo[16:24], ctr)
	binary.BigEndian.PutUint64(encInfo[24:32], seq)

	ek, err := hkdf.Expand(sha256.New, prk, string(encInfo[:]), 32)
	if err != nil {
		return encKey, commitKey, err
	}
	copy(encKey[:], ek)
	clear(ek)

	var comInfo [32]byte
	copy(comInfo[0:15], "ironseal-com-v1")
	comInfo[15] = algID
	binary.BigEndian.PutUint64(comInfo[16:24], ctr)
	binary.BigEndian.PutUint64(comInfo[24:32], seq)

	ck, err := hkdf.Expand(sha256.New, prk, string(comInfo[:]), 32)
	if err != nil {
		clear(encKey[:])
		return encKey, commitKey, err
	}
	copy(commitKey[:], ck)
	clear(ck)

	return encKey, commitKey, nil
}

// ComputeStateCommit produces a computationally hiding keyed commitment to plaintext.
func ComputeStateCommit(commitKey [32]byte, plaintext []byte) [32]byte {
	mac := hmac.New(sha256.New, commitKey[:])
	mac.Write(plaintext)
	var out [32]byte
	mac.Sum(out[:0])
	return out
}

// ComputeChainLink computes H_i from fixed-width canonical fields (113B preimage).
func ComputeChainLink(campaignID [16]byte, ctr, seq uint64, flags uint8, prevHash, stateCommit [32]byte) [32]byte {
	var buf [113]byte
	copy(buf[0:16], "ironseal-link-v1")
	copy(buf[16:32], campaignID[:])
	binary.BigEndian.PutUint64(buf[32:40], ctr)
	binary.BigEndian.PutUint64(buf[40:48], seq)
	buf[48] = flags
	copy(buf[49:81], prevHash[:])
	copy(buf[81:113], stateCommit[:])
	return sha256.Sum256(buf[:])
}

// ComputeCertQualifyingData binds H_N and a 32-byte verifier challenge nonce into 32B qualifyingData.
func ComputeCertQualifyingData(chainTip, nonce [32]byte) [32]byte {
	var buf [80]byte
	copy(buf[0:16], "ironseal-cert-v1")
	copy(buf[16:48], chainTip[:])
	copy(buf[48:80], nonce[:])
	return sha256.Sum256(buf[:])
}

// ComputeSealedDigest hashes length-prefixed sealed TPM public and private blobs.
func ComputeSealedDigest(pub, priv []byte) [32]byte {
	h := sha256.New()
	var u4 [4]byte
	binary.BigEndian.PutUint32(u4[:], uint32(len(pub)))
	h.Write(u4[:])
	h.Write(pub)
	binary.BigEndian.PutUint32(u4[:], uint32(len(priv)))
	h.Write(u4[:])
	h.Write(priv)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func NewNonce(algID uint8) ([]byte, error) {
	n, err := NonceSize(algID)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, n)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return nonce, nil
}

func newAEAD(algID uint8, key [32]byte) (cipher.AEAD, error) {
	switch algID {
	case AlgXChaCha20Poly1305:
		return chacha20poly1305.NewX(key[:])
	case AlgAES256GCM:
		block, err := aes.NewCipher(key[:])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	default:
		return nil, ErrUnsupportedAlg
	}
}

func EncryptAEAD(algID uint8, key [32]byte, nonce, plaintext, aad []byte) ([]byte, error) {
	aead, err := newAEAD(algID, key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("invalid nonce length %d (want %d)", len(nonce), aead.NonceSize())
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

func DecryptAEAD(algID uint8, key [32]byte, nonce, ciphertext, aad []byte) ([]byte, error) {
	aead, err := newAEAD(algID, key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("invalid nonce length %d (want %d)", len(nonce), aead.NonceSize())
	}
	pt, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return pt, nil
}

func Equal32(a, b [32]byte) bool {
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// MixEntropy XORs host CSPRNG bytes with optional TPM hardware RNG bytes.
func MixEntropy(tpmRand []byte) ([32]byte, error) {
	var out [32]byte
	if _, err := rand.Read(out[:]); err != nil {
		return out, err
	}
	for i := 0; i < len(out) && i < len(tpmRand); i++ {
		out[i] ^= tpmRand[i]
	}
	return out, nil
}
