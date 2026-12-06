package crypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	EnvelopeMagic    = "IRNSEAL1"
	EnvelopeVersion  = 1
	ChainLogMagic    = "IRNLOG01"
	ChainLogHdrSize  = 40  // 8B magic + 32B H_0
	ChainRecordSize  = 113 // 8 + 8 + 1 + 32 + 32 + 32
	MaxSavePayload   = 64 << 20
	MaxTPMBlobSize   = 4096
	FixedHeaderBytes = 8 + 1 + 1 + 1 + 1 + 16 + 4 + 8 + 4 + 8 + 8 + 32 + 32 + 32 + 32 + 1 // 189 bytes before nonce + payloadLen(4)
)

var (
	ErrInvalidEnvelope = errors.New("invalid save envelope")
	ErrInvalidChainLog = errors.New("invalid chain log")
)

type EnvelopeHeader struct {
	Version      uint8
	AlgID        uint8
	Flags        uint8
	CampaignID   [16]byte
	NVIndex      uint32
	BaseCtr      uint64
	EpochK       uint32
	Ctr          uint64
	Seq          uint64
	PrevHash     [32]byte
	StateCommit  [32]byte
	EntryHash    [32]byte
	SealedDigest [32]byte
	Nonce        []byte
	PayloadLen   uint32
}

type Envelope struct {
	Header     EnvelopeHeader
	SealedPub  []byte
	SealedPriv []byte
	Ciphertext []byte
}

func (h EnvelopeHeader) MarshalAAD() ([]byte, error) {
	if len(h.Nonce) == 0 || len(h.Nonce) > 255 {
		return nil, fmt.Errorf("%w: invalid nonce len %d", ErrInvalidEnvelope, len(h.Nonce))
	}
	buf := make([]byte, FixedHeaderBytes+len(h.Nonce)+4)
	off := 0
	copy(buf[off:off+8], EnvelopeMagic)
	off += 8
	buf[off] = h.Version
	buf[off+1] = h.AlgID
	buf[off+2] = h.Flags
	buf[off+3] = 0 // reserved
	off += 4
	copy(buf[off:off+16], h.CampaignID[:])
	off += 16
	binary.BigEndian.PutUint32(buf[off:off+4], h.NVIndex)
	off += 4
	binary.BigEndian.PutUint64(buf[off:off+8], h.BaseCtr)
	off += 8
	binary.BigEndian.PutUint32(buf[off:off+4], h.EpochK)
	off += 4
	binary.BigEndian.PutUint64(buf[off:off+8], h.Ctr)
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], h.Seq)
	off += 8
	copy(buf[off:off+32], h.PrevHash[:])
	off += 32
	copy(buf[off:off+32], h.StateCommit[:])
	off += 32
	copy(buf[off:off+32], h.EntryHash[:])
	off += 32
	copy(buf[off:off+32], h.SealedDigest[:])
	off += 32
	buf[off] = uint8(len(h.Nonce))
	off++
	copy(buf[off:off+len(h.Nonce)], h.Nonce)
	off += len(h.Nonce)
	binary.BigEndian.PutUint32(buf[off:off+4], h.PayloadLen)
	return buf, nil
}

func (e Envelope) Marshal() ([]byte, error) {
	if len(e.SealedPub) > MaxTPMBlobSize || len(e.SealedPriv) > MaxTPMBlobSize {
		return nil, fmt.Errorf("%w: TPM blob exceeds %d bytes", ErrInvalidEnvelope, MaxTPMBlobSize)
	}
	if len(e.Ciphertext) > MaxSavePayload {
		return nil, fmt.Errorf("%w: payload exceeds limit", ErrInvalidEnvelope)
	}
	e.Header.PayloadLen = uint32(len(e.Ciphertext))
	aad, err := e.Header.MarshalAAD()
	if err != nil {
		return nil, err
	}
	total := len(aad) + 4 + len(e.SealedPub) + 4 + len(e.SealedPriv) + len(e.Ciphertext)
	out := make([]byte, total)
	off := copy(out, aad)
	binary.BigEndian.PutUint32(out[off:off+4], uint32(len(e.SealedPub)))
	off += 4
	off += copy(out[off:], e.SealedPub)
	binary.BigEndian.PutUint32(out[off:off+4], uint32(len(e.SealedPriv)))
	off += 4
	off += copy(out[off:], e.SealedPriv)
	copy(out[off:], e.Ciphertext)
	return out, nil
}

func UnmarshalEnvelope(data []byte) (*Envelope, []byte, error) {
	if len(data) < FixedHeaderBytes+4 {
		return nil, nil, fmt.Errorf("%w: truncated header", ErrInvalidEnvelope)
	}
	if !bytes.Equal(data[0:8], []byte(EnvelopeMagic)) {
		return nil, nil, fmt.Errorf("%w: bad magic", ErrInvalidEnvelope)
	}
	var h EnvelopeHeader
	off := 8
	h.Version = data[off]
	h.AlgID = data[off+1]
	h.Flags = data[off+2]
	reserved := data[off+3]
	off += 4
	if h.Version != EnvelopeVersion {
		return nil, nil, fmt.Errorf("%w: unsupported version %d", ErrInvalidEnvelope, h.Version)
	}
	if reserved != 0 {
		return nil, nil, fmt.Errorf("%w: non-zero reserved byte", ErrInvalidEnvelope)
	}
	copy(h.CampaignID[:], data[off:off+16])
	off += 16
	h.NVIndex = binary.BigEndian.Uint32(data[off : off+4])
	off += 4
	h.BaseCtr = binary.BigEndian.Uint64(data[off : off+8])
	off += 8
	h.EpochK = binary.BigEndian.Uint32(data[off : off+4])
	off += 4
	h.Ctr = binary.BigEndian.Uint64(data[off : off+8])
	off += 8
	h.Seq = binary.BigEndian.Uint64(data[off : off+8])
	off += 8
	copy(h.PrevHash[:], data[off:off+32])
	off += 32
	copy(h.StateCommit[:], data[off:off+32])
	off += 32
	copy(h.EntryHash[:], data[off:off+32])
	off += 32
	copy(h.SealedDigest[:], data[off:off+32])
	off += 32

	nonceLen := int(data[off])
	off++
	expectedNonce, err := NonceSize(h.AlgID)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	if nonceLen != expectedNonce {
		return nil, nil, fmt.Errorf("%w: nonce length %d != %d", ErrInvalidEnvelope, nonceLen, expectedNonce)
	}
	if len(data) < off+nonceLen+4 {
		return nil, nil, fmt.Errorf("%w: truncated nonce/len", ErrInvalidEnvelope)
	}
	h.Nonce = append([]byte(nil), data[off:off+nonceLen]...)
	off += nonceLen
	h.PayloadLen = binary.BigEndian.Uint32(data[off : off+4])
	off += 4
	if h.PayloadLen > MaxSavePayload {
		return nil, nil, fmt.Errorf("%w: payload length %d exceeds limit", ErrInvalidEnvelope, h.PayloadLen)
	}

	aad := data[:off]

	if len(data) < off+4 {
		return nil, nil, fmt.Errorf("%w: truncated sealed pub len", ErrInvalidEnvelope)
	}
	pubLen := binary.BigEndian.Uint32(data[off : off+4])
	off += 4
	if pubLen > MaxTPMBlobSize || len(data) < off+int(pubLen)+4 {
		return nil, nil, fmt.Errorf("%w: invalid sealed pub len %d", ErrInvalidEnvelope, pubLen)
	}
	sealedPub := append([]byte(nil), data[off:off+int(pubLen)]...)
	off += int(pubLen)

	privLen := binary.BigEndian.Uint32(data[off : off+4])
	off += 4
	if privLen > MaxTPMBlobSize || len(data) < off+int(privLen) {
		return nil, nil, fmt.Errorf("%w: invalid sealed priv len %d", ErrInvalidEnvelope, privLen)
	}
	sealedPriv := append([]byte(nil), data[off:off+int(privLen)]...)
	off += int(privLen)

	if len(data)-off != int(h.PayloadLen) {
		return nil, nil, fmt.Errorf("%w: remaining bytes %d != payload_len %d", ErrInvalidEnvelope, len(data)-off, h.PayloadLen)
	}
	ct := append([]byte(nil), data[off:]...)

	// Verify sealed_digest matches sealedPub || sealedPriv before touching TPM.
	actualDigest := ComputeSealedDigest(sealedPub, sealedPriv)
	if !Equal32(actualDigest, h.SealedDigest) {
		return nil, nil, fmt.Errorf("%w: sealed blob digest mismatch", ErrInvalidEnvelope)
	}

	env := &Envelope{
		Header:     h,
		SealedPub:  sealedPub,
		SealedPriv: sealedPriv,
		Ciphertext: ct,
	}
	return env, append([]byte(nil), aad...), nil
}

// ChainRecord is a fixed 113-byte append-only WAL record in chain.log.
type ChainRecord struct {
	Seq         uint64
	Ctr         uint64
	Flags       uint8
	PrevHash    [32]byte
	StateCommit [32]byte
	EntryHash   [32]byte
}

func (r ChainRecord) Marshal() [ChainRecordSize]byte {
	var buf [ChainRecordSize]byte
	binary.BigEndian.PutUint64(buf[0:8], r.Seq)
	binary.BigEndian.PutUint64(buf[8:16], r.Ctr)
	buf[16] = r.Flags
	copy(buf[17:49], r.PrevHash[:])
	copy(buf[49:81], r.StateCommit[:])
	copy(buf[81:113], r.EntryHash[:])
	return buf
}

func UnmarshalChainRecord(data []byte) (ChainRecord, error) {
	if len(data) != ChainRecordSize {
		return ChainRecord{}, fmt.Errorf("%w: bad record size %d", ErrInvalidChainLog, len(data))
	}
	var r ChainRecord
	r.Seq = binary.BigEndian.Uint64(data[0:8])
	r.Ctr = binary.BigEndian.Uint64(data[8:16])
	r.Flags = data[16]
	copy(r.PrevHash[:], data[17:49])
	copy(r.StateCommit[:], data[49:81])
	copy(r.EntryHash[:], data[81:113])
	return r, nil
}

func MarshalChainLogHeader(h0 [32]byte) [ChainLogHdrSize]byte {
	var buf [ChainLogHdrSize]byte
	copy(buf[0:8], ChainLogMagic)
	copy(buf[8:40], h0[:])
	return buf
}

func ParseChainLog(data []byte) (h0 [32]byte, records []ChainRecord, tornTail int, err error) {
	if len(data) < ChainLogHdrSize {
		return h0, nil, 0, fmt.Errorf("%w: file smaller than header (%d)", ErrInvalidChainLog, len(data))
	}
	if !bytes.Equal(data[0:8], []byte(ChainLogMagic)) {
		return h0, nil, 0, fmt.Errorf("%w: bad magic", ErrInvalidChainLog)
	}
	copy(h0[:], data[8:40])
	body := data[ChainLogHdrSize:]
	n := len(body) / ChainRecordSize
	tornTail = len(body) % ChainRecordSize
	records = make([]ChainRecord, n)
	for i := 0; i < n; i++ {
		rec, err := UnmarshalChainRecord(body[i*ChainRecordSize : (i+1)*ChainRecordSize])
		if err != nil {
			return h0, nil, tornTail, err
		}
		records[i] = rec
	}
	return h0, records, tornTail, nil
}

// IsEpochBoundary returns true when seq (>1) must advance the TPM monotonic counter.
func IsEpochBoundary(seq uint64, epochK uint32, checkpoint bool) bool {
	if seq <= 1 {
		return false
	}
	if checkpoint {
		return true
	}
	return (seq-1)%uint64(epochK) == 0
}

// VerifyChain validates sequential hash links and monotonic epoch counter rules from H_0.
func VerifyChain(h0 [32]byte, campaignID [16]byte, baseCtr uint64, epochK uint32, records []ChainRecord) error {
	if epochK == 0 {
		return fmt.Errorf("%w: epoch_k is zero", ErrChainBroken)
	}
	prevHash := h0
	var prevCtr uint64
	for i, r := range records {
		expectedSeq := uint64(i + 1)
		if r.Seq != expectedSeq {
			return fmt.Errorf("%w: seq %d != expected %d", ErrChainBroken, r.Seq, expectedSeq)
		}
		if !Equal32(r.PrevHash, prevHash) {
			return fmt.Errorf("%w: prev_hash mismatch at seq %d", ErrChainBroken, r.Seq)
		}
		if i == 0 {
			if r.Ctr != baseCtr {
				return fmt.Errorf("%w: seq 1 ctr %d != base_ctr %d", ErrCounterViolation, r.Ctr, baseCtr)
			}
		} else {
			wantInc := IsEpochBoundary(r.Seq, epochK, (r.Flags&FlagCheckpoint) != 0)
			if wantInc {
				if r.Ctr != prevCtr+1 {
					return fmt.Errorf("%w: seq %d expected ctr %d, got %d", ErrCounterViolation, r.Seq, prevCtr+1, r.Ctr)
				}
			} else {
				if r.Ctr != prevCtr {
					return fmt.Errorf("%w: seq %d unexpected ctr jump %d -> %d", ErrCounterViolation, r.Seq, prevCtr, r.Ctr)
				}
			}
		}
		expectedHash := ComputeChainLink(campaignID, r.Ctr, r.Seq, r.Flags, r.PrevHash, r.StateCommit)
		if !Equal32(r.EntryHash, expectedHash) {
			return fmt.Errorf("%w: entry_hash mismatch at seq %d", ErrChainBroken, r.Seq)
		}
		prevHash = r.EntryHash
		prevCtr = r.Ctr
	}
	return nil
}
