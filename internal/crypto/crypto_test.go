package crypto

import (
	"bytes"
	"testing"
)

func TestSealedPayloadRoundTrip(t *testing.T) {
	in := SealedPayload{
		BaseCtr: 7,
		NVIndex: 0x01800001,
		EpochK:  5,
		AlgID:   AlgXChaCha20Poly1305,
		Mode:    ModePolicyNV,
	}
	copy(in.EpochKey[:], bytes.Repeat([]byte{0xAB}, 32))
	copy(in.CampaignID[:], bytes.Repeat([]byte{0xCD}, 16))
	copy(in.GenesisHash[:], bytes.Repeat([]byte{0xEF}, 32))

	raw := in.Marshal()
	if len(raw) != SealedPayloadSize {
		t.Fatalf("expected %d bytes, got %d", SealedPayloadSize, len(raw))
	}
	out, err := UnmarshalSealedPayload(raw)
	if err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if out != in {
		t.Fatalf("roundtrip mismatch: %+v != %+v", out, in)
	}
}

func TestAEADAndKeyDerivation(t *testing.T) {
	var epochKey [32]byte
	var cid [16]byte
	copy(epochKey[:], bytes.Repeat([]byte{0x11}, 32))
	copy(cid[:], bytes.Repeat([]byte{0x22}, 16))

	for _, alg := range []uint8{AlgXChaCha20Poly1305, AlgAES256GCM} {
		ek1, ck1, err := DeriveSaveKeys(epochKey, cid, alg, 1, 1)
		if err != nil {
			t.Fatalf("derive keys: %v", err)
		}
		ek2, _, err := DeriveSaveKeys(epochKey, cid, alg, 1, 2)
		if err != nil {
			t.Fatalf("derive keys 2: %v", err)
		}
		if Equal32(ek1, ck1) {
			t.Fatalf("encKey and commitKey collided for alg %d", alg)
		}
		if Equal32(ek1, ek2) {
			t.Fatalf("keys did not vary across seq for alg %d", alg)
		}

		nonce, err := NewNonce(alg)
		if err != nil {
			t.Fatalf("nonce: %v", err)
		}
		pt := []byte("ironman save state turn 1 hp=100 seed=42")
		aad := []byte("canonical-header-bytes")
		ct, err := EncryptAEAD(alg, ek1, nonce, pt, aad)
		if err != nil {
			t.Fatalf("encrypt: %v", err)
		}
		got, err := DecryptAEAD(alg, ek1, nonce, ct, aad)
		if err != nil {
			t.Fatalf("decrypt: %v", err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("plaintext mismatch")
		}

		// Tamper ciphertext
		ctBad := append([]byte(nil), ct...)
		ctBad[0] ^= 0x01
		if _, err := DecryptAEAD(alg, ek1, nonce, ctBad, aad); err == nil {
			t.Fatalf("expected error on tampered ciphertext")
		}

		// Tamper AAD
		aadBad := append([]byte(nil), aad...)
		aadBad[0] ^= 0x01
		if _, err := DecryptAEAD(alg, ek1, nonce, ct, aadBad); err == nil {
			t.Fatalf("expected error on tampered AAD")
		}
	}
}

func TestEnvelopeRoundTripAndTamper(t *testing.T) {
	pub := []byte("dummy-tpm-pub")
	priv := []byte("dummy-tpm-priv")
	nonce, _ := NewNonce(AlgXChaCha20Poly1305)
	env := Envelope{
		Header: EnvelopeHeader{
			Version:      EnvelopeVersion,
			AlgID:        AlgXChaCha20Poly1305,
			Flags:        FlagPolicyNV,
			NVIndex:      0x01800001,
			BaseCtr:      1,
			EpochK:       1,
			Ctr:          1,
			Seq:          1,
			SealedDigest: ComputeSealedDigest(pub, priv),
			Nonce:        nonce,
		},
		SealedPub:  pub,
		SealedPriv: priv,
		Ciphertext: []byte("ciphertext-plus-tag"),
	}
	raw, err := env.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	parsed, aad, err := UnmarshalEnvelope(raw)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(aad) == 0 || !bytes.Equal(parsed.Ciphertext, env.Ciphertext) {
		t.Fatalf("parsed envelope mismatch")
	}

	// Trailing garbage must be rejected
	if _, _, err := UnmarshalEnvelope(append(raw, 0x00)); err == nil {
		t.Fatalf("expected error on trailing bytes")
	}

	// Modifying sealed blob without updating SealedDigest must be rejected
	bad := append([]byte(nil), raw...)
	bad[len(aad)+5] ^= 0xFF
	if _, _, err := UnmarshalEnvelope(bad); err == nil {
		t.Fatalf("expected error on tampered sealed blob")
	}
}

func TestChainVerificationAndCadence(t *testing.T) {
	var cid [16]byte
	var h0 [32]byte
	copy(cid[:], []byte("0123456789abcdef"))
	copy(h0[:], bytes.Repeat([]byte{0x55}, 32))

	const baseCtr uint64 = 4
	const epochK uint32 = 3

	var recs []ChainRecord
	prev := h0
	ctr := baseCtr
	for seq := uint64(1); seq <= 8; seq++ {
		var flags uint8 = FlagPolicyNV
		if seq == 3 {
			flags |= FlagCheckpoint // explicit checkpoint mid-epoch
		}
		if seq > 1 && IsEpochBoundary(seq, epochK, (flags&FlagCheckpoint) != 0) {
			ctr++
		}
		var commit [32]byte
		commit[0] = byte(seq)
		eh := ComputeChainLink(cid, ctr, seq, flags, prev, commit)
		recs = append(recs, ChainRecord{
			Seq:         seq,
			Ctr:         ctr,
			Flags:       flags,
			PrevHash:    prev,
			StateCommit: commit,
			EntryHash:   eh,
		})
		prev = eh
	}

	if err := VerifyChain(h0, cid, baseCtr, epochK, recs); err != nil {
		t.Fatalf("valid chain failed: %v", err)
	}

	// Skipping an epoch increment must fail
	bad := append([]ChainRecord(nil), recs...)
	bad[3].Ctr = bad[2].Ctr // seq 4 should have incremented (seq-1=3 % 3 == 0)
	bad[3].EntryHash = ComputeChainLink(cid, bad[3].Ctr, bad[3].Seq, bad[3].Flags, bad[3].PrevHash, bad[3].StateCommit)
	if err := VerifyChain(h0, cid, baseCtr, epochK, bad[:4]); err == nil {
		t.Fatalf("expected counter violation when skipping epoch boundary")
	}
}
