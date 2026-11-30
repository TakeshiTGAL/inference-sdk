package nearai

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestAMDModelRequiresSNPPolicy(t *testing.T) {
	proof, err := os.ReadFile("testdata/milan.scale")
	if err != nil {
		t.Fatal(err)
	}
	model, _, _ := attestationFixture(t, Ed25519)
	model.DstackAttestation = hex.EncodeToString(proof)
	_, err = VerifyModelAttestation(context.Background(), model, ModelClientBinding{Nonce: model.Nonce}, VerificationOptions{})
	requireCode(t, err, "policy.snp_policy_required")
}

func TestAttestationRejectsTampering(t *testing.T) {
	tests := []struct {
		name, code string
		mutate     func(*ModelAttestation, *QuoteVerificationResult, *ModelClientBinding, *VerificationOptions)
	}{
		{
			"nonce",
			"binding.nonce_mismatch",
			func(a *ModelAttestation, q *QuoteVerificationResult, b *ModelClientBinding, o *VerificationOptions) {
				b.Nonce = strings.Repeat("cd", 32)
			},
		},
		{
			"quote nonce",
			"binding.nonce_mismatch",
			func(a *ModelAttestation, q *QuoteVerificationResult, b *ModelClientBinding, o *VerificationOptions) {
				q.ReportData[63] ^= 1
			},
		},
		{
			"signer",
			"binding.report_data_mismatch",
			func(a *ModelAttestation, q *QuoteVerificationResult, b *ModelClientBinding, o *VerificationOptions) {
				q.ReportData[0] ^= 1
			},
		},
		{
			"debug",
			"policy.debug_enabled",
			func(a *ModelAttestation, q *QuoteVerificationResult, b *ModelClientBinding, o *VerificationOptions) {
				q.DebugEnabled = true
			},
		},
		{
			"tcb",
			"policy.tcb_status_not_allowed",
			func(a *ModelAttestation, q *QuoteVerificationResult, b *ModelClientBinding, o *VerificationOptions) {
				q.TCBStatus = "Revoked"
			},
		},
		{
			"compose",
			"measurement.app_compose_mrconfigid_mismatch",
			func(a *ModelAttestation, q *QuoteVerificationResult, b *ModelClientBinding, o *VerificationOptions) {
				a.AppCompose += " "
			},
		},
		{
			"rtmr",
			"measurement.rtmr3_mismatch",
			func(a *ModelAttestation, q *QuoteVerificationResult, b *ModelClientBinding, o *VerificationOptions) {
				q.RTMR3[0] ^= 1
			},
		},
		{
			"envelope",
			"quote.verification_failed",
			func(a *ModelAttestation, q *QuoteVerificationResult, b *ModelClientBinding, o *VerificationOptions) {
				a.DstackAttestation = "ff"
			},
		},
		{
			"key",
			"binding.model_public_key_mismatch",
			func(a *ModelAttestation, q *QuoteVerificationResult, b *ModelClientBinding, o *VerificationOptions) {
				a.SigningPublicKey = strings.Repeat("11", 32)
			},
		},
		{
			"gpu required",
			"policy.gpu_evidence_required",
			func(a *ModelAttestation, q *QuoteVerificationResult, b *ModelClientBinding, o *VerificationOptions) {
				o.Policy.RequireGPUEvidence = true
			},
		},
		{
			"deployment",
			"provenance.verification_failed",
			func(a *ModelAttestation, q *QuoteVerificationResult, b *ModelClientBinding, o *VerificationOptions) {
				o.DeploymentVerifier = func(context.Context, MeasuredDeployment) error { return errors.New("denied") }
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, q, _ := attestationFixture(t, Ed25519)
			b := ModelClientBinding{Nonce: a.Nonce}
			o := VerificationOptions{}
			tt.mutate(&a, &q, &b, &o)
			if tt.name == "quote nonce" || tt.name == "signer" {
				a.DstackAttestation = modelEnvelope([]byte{0xff}, q.ReportData)
			}
			o.QuoteVerifier = fixedQuote(q)
			_, e := VerifyModelAttestation(context.Background(), a, b, o)
			requireCode(t, e, tt.code)
		})
	}
}
func TestModelAttestationSuccess(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	o := VerificationOptions{QuoteVerifier: fixedQuote(q)}
	v, e := VerifyModelAttestation(context.Background(), a, ModelClientBinding{Nonce: a.Nonce}, o)
	if e != nil || v.GPUEvidence != "not_provided" || v.Report == nil || v.Report.DstackAttestation != a.DstackAttestation {
		t.Fatalf("%+v %v", v, e)
	}
}

func TestTCBPolicy(t *testing.T) {
	for _, tc := range []struct {
		status            string
		acceptedByDefault bool
	}{
		{"OutOfDate", true},
		{"TDRelaunchAdvised", true},
		{"TDRelaunchAdvisedConfigurationNeeded", false},
		{"Unknown", false},
	} {
		t.Run(tc.status, func(t *testing.T) {
			a, q, _ := attestationFixture(t, Ed25519)
			q.TCBStatus = tc.status
			options := VerificationOptions{QuoteVerifier: fixedQuote(q)}
			binding := ModelClientBinding{Nonce: a.Nonce}

			_, err := VerifyModelAttestation(context.Background(), a, binding, options)
			if tc.acceptedByDefault {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				requireCode(t, err, "policy.tcb_status_not_allowed")
			}
			options.Policy.AcceptedTCBStatuses = []string{tc.status}
			if _, err := VerifyModelAttestation(context.Background(), a, binding, options); err != nil {
				t.Fatal(err)
			}
			options.Policy.AcceptedTCBStatuses = []string{"UpToDate"}
			_, err = VerifyModelAttestation(context.Background(), a, binding, options)
			requireCode(t, err, "policy.tcb_status_not_allowed")
		})
	}
}
