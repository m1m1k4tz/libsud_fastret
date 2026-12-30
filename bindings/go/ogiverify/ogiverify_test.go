package ogiverify

import "testing"

func TestRejectMalformedBundle(t *testing.T) {
	if _, err := VerifyQuoteBundle([]byte{1, 2, 3, 4}, nil, true); err == nil {
		t.Fatal("expected malformed bundle to be rejected")
	}
}
