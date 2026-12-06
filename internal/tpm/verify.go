package tpm

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"

	"github.com/google/go-tpm/tpm2"
)

// VerifyNVCert performs offline cryptographic verification of a TPM2_NV_Certify receipt.
func VerifyNVCert(akPubRaw, nvPubRaw, attestRaw, sigRaw []byte, expectedQD [32]byte, expectedCtr uint64) error {
	// 1. Decode and validate AK public key (must be restricted ECDSA-P256 signing key).
	ak2b, err := tpm2.Unmarshal[tpm2.TPM2BPublic](akPubRaw)
	if err != nil {
		return fmt.Errorf("%w: unmarshal AK pub: %v", ErrCertVerification, err)
	}
	akPub, err := ak2b.Contents()
	if err != nil {
		return fmt.Errorf("%w: AK contents: %v", ErrCertVerification, err)
	}
	if !akPub.ObjectAttributes.Restricted || !akPub.ObjectAttributes.SignEncrypt || !akPub.ObjectAttributes.FixedTPM {
		return fmt.Errorf("%w: AK lacks restricted/sign/fixedTPM attributes", ErrCertVerification)
	}
	eccPt, err := akPub.Unique.ECC()
	if err != nil {
		return fmt.Errorf("%w: AK is not ECC: %v", ErrCertVerification, err)
	}
	pubKey := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(eccPt.X.Buffer),
		Y:     new(big.Int).SetBytes(eccPt.Y.Buffer),
	}

	// 2. Decode TPM signature and verify ECDSA-SHA256 over attestRaw.
	sig, err := tpm2.Unmarshal[tpm2.TPMTSignature](sigRaw)
	if err != nil {
		return fmt.Errorf("%w: unmarshal signature: %v", ErrCertVerification, err)
	}
	ecdsaSig, err := sig.Signature.ECDSA()
	if err != nil {
		return fmt.Errorf("%w: signature is not ECDSA: %v", ErrCertVerification, err)
	}
	r := new(big.Int).SetBytes(ecdsaSig.SignatureR.Buffer)
	s := new(big.Int).SetBytes(ecdsaSig.SignatureS.Buffer)
	digest := sha256.Sum256(attestRaw)
	if !ecdsa.Verify(pubKey, digest[:], r, s) {
		return fmt.Errorf("%w: ECDSA signature invalid", ErrCertVerification)
	}

	// 3. Parse TPMS_ATTEST and enforce TPM_GENERATED_VALUE + NV_Certify semantics.
	attest, err := tpm2.Unmarshal[tpm2.TPMSAttest](attestRaw)
	if err != nil {
		return fmt.Errorf("%w: unmarshal TPMS_ATTEST: %v", ErrCertVerification, err)
	}
	if attest.Magic != tpm2.TPMGeneratedValue {
		return fmt.Errorf("%w: bad magic 0x%08x", ErrCertVerification, uint32(attest.Magic))
	}
	if attest.Type != tpm2.TPMSTAttestNV {
		return fmt.Errorf("%w: unexpected attest type 0x%04x", ErrCertVerification, uint16(attest.Type))
	}
	if !bytes.Equal(attest.ExtraData.Buffer, expectedQD[:]) {
		return fmt.Errorf("%w: qualifyingData mismatch", ErrCertVerification)
	}

	nvInfo, err := attest.Attested.NV()
	if err != nil {
		return fmt.Errorf("%w: decode NV certify info: %v", ErrCertVerification, err)
	}
	if nvInfo.Offset != 0 || len(nvInfo.NVContents.Buffer) != 8 {
		return fmt.Errorf("%w: unexpected NV offset/size (%d/%d)", ErrCertVerification, nvInfo.Offset, len(nvInfo.NVContents.Buffer))
	}
	actualCtr := binary.BigEndian.Uint64(nvInfo.NVContents.Buffer)
	if actualCtr != expectedCtr {
		return fmt.Errorf("%w: certified counter %d != expected %d", ErrCertVerification, actualCtr, expectedCtr)
	}

	// 4. Verify TPMS_NV_PUBLIC attributes & Name binding (blocks mutable ORDINARY index spoofing).
	nvPub, err := tpm2.Unmarshal[tpm2.TPMSNVPublic](nvPubRaw)
	if err != nil {
		return fmt.Errorf("%w: unmarshal TPMS_NV_PUBLIC: %v", ErrCertVerification, err)
	}
	if nvPub.NameAlg != tpm2.TPMAlgSHA256 {
		return fmt.Errorf("%w: unexpected NV nameAlg 0x%04x", ErrCertVerification, uint16(nvPub.NameAlg))
	}
	if nvPub.Attributes.NT != tpm2.TPMNTCounter {
		return fmt.Errorf("%w: NV index is not a monotonic counter (NT=%d)", ErrCertVerification, nvPub.Attributes.NT)
	}
	if nvPub.Attributes.Orderly {
		return fmt.Errorf("%w: NV counter has Orderly=true (vulnerable to power-cut rollback)", ErrCertVerification)
	}
	if !nvPub.Attributes.Written {
		return fmt.Errorf("%w: NV counter not initialized (Written=false)", ErrCertVerification)
	}

	// Recompute canonical TPM Name = be16(TPM_ALG_SHA256) || SHA-256(TPMS_NV_PUBLIC).
	h := sha256.Sum256(nvPubRaw)
	expectedName := make([]byte, 2+32)
	binary.BigEndian.PutUint16(expectedName[0:2], uint16(tpm2.TPMAlgSHA256))
	copy(expectedName[2:], h[:])
	if !bytes.Equal(expectedName, nvInfo.IndexName.Buffer) {
		return fmt.Errorf("%w: TPMS_NV_PUBLIC Name mismatch against attested IndexName", ErrCertVerification)
	}

	return nil
}
