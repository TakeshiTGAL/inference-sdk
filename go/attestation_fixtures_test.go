package nearai

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func requireCode(t *testing.T, e error, code string) {
	t.Helper()
	var failure *Error
	if !errors.As(e, &failure) || failure.Code != code {
		t.Fatalf("want %s, got %v", code, e)
	}
}
func modelEnvelope(quote, report []byte) string {
	payload := []byte{0, 0}
	if n := len(quote); n < 64 {
		payload = append(payload, byte(n<<2))
	} else {
		payload = append(payload, byte(n<<2|1), byte(n>>6))
	}
	payload = append(payload, quote...)
	payload = append(payload, 0, 4, 48)
	payload = append(payload, "system-ready"...)
	payload = append(payload, 0)
	payload = append(payload, report...)
	return hex.EncodeToString(append(payload, 0))
}

func readyDigest() [48]byte { return sha512.Sum384(append([]byte{1, 0, 0, 8}, ":system-ready:"...)) }
func gatewayEvents() json.RawMessage {
	digest := readyDigest()
	events, _ := json.Marshal([]map[string]any{{"imr": 3, "digest": hex.EncodeToString(digest[:])}})
	return events
}
func attestationFixture(t *testing.T, algo SigningAlgo) (ModelAttestation, QuoteVerificationResult, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	signer := hex.EncodeToString(pub)
	if algo == ECDSA {
		signer = strings.Repeat("11", 20)
	}
	n := strings.Repeat("ab", 32)
	address, _ := unhex(signer)
	nb, _ := unhex(n)
	report := make([]byte, 64)
	copy(report, address)
	copy(report[32:], nb)
	compose := `{"docker_compose_file":"services: {}"}`
	hash := sha256.Sum256([]byte(compose))
	mr := make([]byte, 48)
	mr[0] = 1
	copy(mr[1:], hash[:])
	digest := readyDigest()
	rtmr := sha512.Sum384(append(make([]byte, 48), digest[:]...))
	a := ModelAttestation{
		ModelEvidence:    ModelEvidence{Nonce: n, Signer: SigningIdentity{algo, signer}, AppCompose: compose, DstackAttestation: modelEnvelope([]byte{0xff}, report)},
		SigningPublicKey: hex.EncodeToString(pub),
	}
	return a, QuoteVerificationResult{TCBStatus: "UpToDate", ReportData: report, MRConfigID: mr, RTMR3: rtmr[:]}, priv
}
func fixedQuote(q QuoteVerificationResult) QuoteVerifier {
	return func(context.Context, string) (QuoteVerificationResult, error) { return q, nil }
}
