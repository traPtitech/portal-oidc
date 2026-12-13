package domain

import (
	"encoding/base64"
	"testing"
)

func TestVerifierRejectsNonCanonicalEncoding(t *testing.T) {
	good := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, v := range []string{good + "=", good + "\n", good[:42], "!" + good[1:], good[:42] + "B", good[:42] + "\n"} {
		if _, e := NewAuthVerifier(v); e == nil {
			t.Fatal("accepted invalid encoding")
		}
	}
	if _, e := NewAuthVerifier(good); e != nil {
		t.Fatal(e)
	}
}
