package auth

import (
	"encoding/json"
	"os"
	"testing"
)

func TestSignatureVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/signature-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		PublicKeyRawHex string
		Vectors         []struct {
			Name, Message, SignatureHex string
			Valid                       any
		}
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	k, err := ParsePublicKey(f.PublicKeyRawHex)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range f.Vectors {
		want, ok := v.Valid.(bool)
		if !ok {
			continue // implementation-defined
		}
		if got := VerifyHex(k, v.Message, v.SignatureHex); got != want {
			t.Errorf("%s: got %v want %v", v.Name, got, want)
		}
	}
}
