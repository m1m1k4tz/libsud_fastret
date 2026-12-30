// Package ogiverify provides MIT-licensed cgo bindings to libogi_verify
// (OpenSSL libcrypto-only, zero libtss2) for Go game/anti-cheat backends.
package ogiverify

/*
#cgo CFLAGS: -I${SRCDIR}/../../../include
#cgo LDFLAGS: ${SRCDIR}/../../../build/libogi_verify.a -lcrypto
#include <stdlib.h>
#include "ogi_verify.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"unsafe"
)

// BootClaims captures semantic Secure Boot and kernel cmdline claims parsed from a TCG event log.
type BootClaims struct {
	SecureBootSeen     bool
	SecureBootEnabled  bool
	HasPK              bool
	HasDB              bool
	HasDBX             bool
	CmdlineSeen        bool
	CmdlineLockdown    bool
	CmdlineIOMMUStrict bool
	CmdlineLSMBPF      bool
	CmdlineSigEnforce  bool
	Cmdline            string
}

// VerifyResult contains the verified claims extracted from an .ogiq TPM2 Quote bundle.
type VerifyResult struct {
	Valid               bool
	TPM2Signed          bool
	ClaimsBound         bool
	EventLogPresent     bool
	EventLogReplayed    bool
	EventLogMatchesPCRs bool
	EventLogEntries     uint32
	PostureMask         uint32
	EBPFActive          uint32
	PCRMask             uint32
	PCRCount            uint16
	TPMClock            uint64
	ResetCount          uint32
	AKPub               [65]byte
	AKSHA256            [32]byte
	PCRDigest           [32]byte
	BootClaims          BootClaims
}

// VerifyQuoteBundle verifies a binary .ogiq bundle produced by sud-attestd.
// expectedNonce may be nil for offline inspection, or 32 bytes for live server challenges.
func VerifyQuoteBundle(bundle []byte, expectedNonce []byte, requireTPM2 bool) (*VerifyResult, error) {
	if len(bundle) == 0 {
		return nil, errors.New("empty quote bundle")
	}
	var noncePtr *C.uint8_t
	if len(expectedNonce) > 0 {
		if len(expectedNonce) != 32 {
			return nil, fmt.Errorf("expectedNonce must be 32 bytes, got %d", len(expectedNonce))
		}
		noncePtr = (*C.uint8_t)(unsafe.Pointer(&expectedNonce[0]))
	}

	var cres C.struct_ogi_verify_result
	rc := C.ogi_verify_quote_bundle(
		(*C.uint8_t)(unsafe.Pointer(&bundle[0])),
		C.size_t(len(bundle)),
		noncePtr,
		C.bool(requireTPM2),
		&cres,
	)
	if rc != 0 {
		return nil, errors.New(C.GoString(&cres.error[0]))
	}

	out := &VerifyResult{
		Valid:               bool(cres.valid),
		TPM2Signed:          bool(cres.tpm2_signed),
		ClaimsBound:         bool(cres.claims_bound),
		EventLogPresent:     bool(cres.event_log_present),
		EventLogReplayed:    bool(cres.event_log_replayed),
		EventLogMatchesPCRs: bool(cres.event_log_matches_pcrs),
		EventLogEntries:     uint32(cres.event_log_entries),
		PostureMask:         uint32(cres.posture_mask),
		EBPFActive:          uint32(cres.ebpf_active),
		PCRMask:             uint32(cres.pcr_mask),
		PCRCount:            uint16(cres.pcr_count),
		TPMClock:            uint64(cres.tpm_clock),
		ResetCount:          uint32(cres.reset_count),
		BootClaims: BootClaims{
			SecureBootSeen:     bool(cres.boot_claims.secure_boot_seen),
			SecureBootEnabled:  bool(cres.boot_claims.secure_boot_enabled),
			HasPK:              bool(cres.boot_claims.has_pk),
			HasDB:              bool(cres.boot_claims.has_db),
			HasDBX:             bool(cres.boot_claims.has_dbx),
			CmdlineSeen:        bool(cres.boot_claims.cmdline_seen),
			CmdlineLockdown:    bool(cres.boot_claims.cmdline_lockdown),
			CmdlineIOMMUStrict: bool(cres.boot_claims.cmdline_iommu_strict),
			CmdlineLSMBPF:      bool(cres.boot_claims.cmdline_lsm_bpf),
			CmdlineSigEnforce:  bool(cres.boot_claims.cmdline_sig_enforce),
			Cmdline:            C.GoString(&cres.boot_claims.cmdline[0]),
		},
	}
	copy(out.AKPub[:], C.GoBytes(unsafe.Pointer(&cres.ak_pub[0]), 65))
	copy(out.AKSHA256[:], C.GoBytes(unsafe.Pointer(&cres.ak_sha256[0]), 32))
	copy(out.PCRDigest[:], C.GoBytes(unsafe.Pointer(&cres.pcr_digest[0]), 32))
	return out, nil
}

// MakeCredential wraps secret (1..32 bytes) for TPM2_ActivateCredential against ekPub + akName.
func MakeCredential(ekPub, akName, secret []byte) (credBlob []byte, encSecret []byte, err error) {
	if len(ekPub) == 0 || len(akName) == 0 || len(secret) == 0 {
		return nil, nil, errors.New("ekPub, akName, and secret must be non-empty")
	}
	cb := make([]byte, 128)
	es := make([]byte, 256)
	clen := C.size_t(len(cb))
	slen := C.size_t(len(es))
	var errBuf [192]C.char

	rc := C.ogi_make_credential(
		(*C.uint8_t)(unsafe.Pointer(&ekPub[0])), C.size_t(len(ekPub)),
		(*C.uint8_t)(unsafe.Pointer(&akName[0])), C.size_t(len(akName)),
		(*C.uint8_t)(unsafe.Pointer(&secret[0])), C.size_t(len(secret)),
		(*C.uint8_t)(unsafe.Pointer(&cb[0])), &clen,
		(*C.uint8_t)(unsafe.Pointer(&es[0])), &slen,
		&errBuf[0], C.size_t(len(errBuf)),
	)
	if rc != 0 {
		return nil, nil, errors.New(C.GoString(&errBuf[0]))
	}
	return cb[:int(clen)], es[:int(slen)], nil
}

// VerifyEKCert verifies an X.509 DER EK certificate against a PEM CA bundle and optional EK TPM2B_PUBLIC.
func VerifyEKCert(ekCertDER, ekPub, caPEM []byte) error {
	if len(ekCertDER) == 0 || len(caPEM) == 0 {
		return errors.New("ekCertDER and caPEM must be non-empty")
	}
	var ekPtr *C.uint8_t
	var ekLen C.size_t
	if len(ekPub) > 0 {
		ekPtr = (*C.uint8_t)(unsafe.Pointer(&ekPub[0]))
		ekLen = C.size_t(len(ekPub))
	}
	var errBuf [192]C.char
	rc := C.ogi_verify_ek_cert(
		(*C.uint8_t)(unsafe.Pointer(&ekCertDER[0])), C.size_t(len(ekCertDER)),
		ekPtr, ekLen,
		nil,
		(*C.char)(unsafe.Pointer(&caPEM[0])), C.size_t(len(caPEM)),
		&errBuf[0], C.size_t(len(errBuf)),
	)
	if rc != 0 {
		return errors.New(C.GoString(&errBuf[0]))
	}
	return nil
}
