package tpm

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/Darsua/ironseal/internal/crypto"
)

// MockBackend provides a non-TPM software counter baseline for E5 ablation benchmarks.
type MockBackend struct {
	mu       sync.Mutex
	counters map[uint32]uint64
	auths    map[uint32][]byte
	maxCount uint64
	wrapKey  [32]byte
}

func NewMockBackend() *MockBackend {
	m := &MockBackend{
		counters: make(map[uint32]uint64),
		auths:    make(map[uint32][]byte),
	}
	_, _ = rand.Read(m.wrapKey[:])
	return m
}

func (m *MockBackend) Name() string     { return "mock" }
func (m *MockBackend) IsHardware() bool { return false }
func (m *MockBackend) Close() error     { return nil }

func (m *MockBackend) GetRandom(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

func (m *MockBackend) IsNVIndexFree(nvIndex uint32) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.counters[nvIndex]
	return !ok, nil
}

func (m *MockBackend) DefineCounter(nvIndex uint32, nvAuth []byte) (uint64, []byte, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.counters[nvIndex]; ok {
		return 0, nil, nil, ErrNVIndexInUse
	}
	m.maxCount++
	m.counters[nvIndex] = m.maxCount
	m.auths[nvIndex] = append([]byte(nil), nvAuth...)
	pub := make([]byte, 4)
	binary.BigEndian.PutUint32(pub, nvIndex)
	h := sha256.Sum256(pub)
	return m.maxCount, h[:], pub, nil
}

func (m *MockBackend) IncrementCounter(nvIndex uint32, _ []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.counters[nvIndex]
	if !ok {
		return fmt.Errorf("mock nv index 0x%08x not found", nvIndex)
	}
	v++
	m.counters[nvIndex] = v
	if v > m.maxCount {
		m.maxCount = v
	}
	return nil
}

func (m *MockBackend) ReadCounter(nvIndex uint32, _ []byte) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.counters[nvIndex]
	if !ok {
		return 0, fmt.Errorf("mock nv index 0x%08x not found", nvIndex)
	}
	return v, nil
}

func (m *MockBackend) ReadNVPublic(nvIndex uint32) ([]byte, []byte, error) {
	pub := make([]byte, 4)
	binary.BigEndian.PutUint32(pub, nvIndex)
	h := sha256.Sum256(pub)
	return h[:], pub, nil
}

func (m *MockBackend) UndefineCounter(nvIndex uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.counters, nvIndex)
	delete(m.auths, nvIndex)
	return nil
}

func (m *MockBackend) ClearTPM() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.counters = make(map[uint32]uint64)
	m.auths = make(map[uint32][]byte)
	m.maxCount = 0
	_, _ = rand.Read(m.wrapKey[:])
	return nil
}

func (m *MockBackend) CreateRestrictedAK(_ []byte) ([]byte, []byte, error) {
	return []byte("mock-ak-pub"), []byte("mock-ak-priv"), nil
}

func (m *MockBackend) SealEpoch(mode uint8, nvIndex uint32, _ []byte, targetCtr uint64, campAuth []byte, payload []byte) ([]byte, []byte, error) {
	nonce, err := crypto.NewNonce(crypto.AlgAES256GCM)
	if err != nil {
		return nil, nil, err
	}
	var aad [13]byte
	aad[0] = mode
	binary.BigEndian.PutUint32(aad[1:5], nvIndex)
	if mode == crypto.ModePolicyNV {
		binary.BigEndian.PutUint64(aad[5:13], targetCtr)
	}
	ct, err := crypto.EncryptAEAD(crypto.AlgAES256GCM, m.wrapKey, nonce, payload, append(aad[:], campAuth...))
	if err != nil {
		return nil, nil, err
	}
	return nonce, ct, nil
}

func (m *MockBackend) UnsealEpoch(mode uint8, nvIndex uint32, _ []byte, expectedCtr uint64, _, campAuth []byte, pubRaw, privRaw []byte) ([]byte, error) {
	if mode == crypto.ModePolicyNV {
		cur, err := m.ReadCounter(nvIndex, nil)
		if err != nil {
			return nil, err
		}
		if cur != expectedCtr {
			return nil, errors.New("mock policy_nv mismatch")
		}
	}
	var aad [13]byte
	aad[0] = mode
	binary.BigEndian.PutUint32(aad[1:5], nvIndex)
	if mode == crypto.ModePolicyNV {
		binary.BigEndian.PutUint64(aad[5:13], expectedCtr)
	}
	return crypto.DecryptAEAD(crypto.AlgAES256GCM, m.wrapKey, pubRaw, privRaw, append(aad[:], campAuth...))
}

func (m *MockBackend) CertifyNV(_ uint32, _, _ []byte, _, _, _ []byte, _ [32]byte) ([]byte, []byte, error) {
	return nil, nil, errors.New("CertifyNV unsupported on mock backend")
}
