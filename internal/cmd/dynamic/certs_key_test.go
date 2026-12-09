package dynamic

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"path/filepath"
	"testing"
)

// A key made here is ECDSA P-384, the key widar certifies, and is read
// back as the same key the next time.
func TestAKeyMadeHereIsP384(t *testing.T) {
	path := filepath.Join(t.TempDir(), "example.com.key")
	key, made, err := loadOrMakeKey(path)
	if err != nil || !made {
		t.Fatalf("made %v: %v", made, err)
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P384() {
		t.Fatalf("the key is %T", key)
	}
	again, made, err := loadOrMakeKey(path)
	if err != nil || made {
		t.Fatalf("made again %v: %v", made, err)
	}
	if !again.(*ecdsa.PrivateKey).Equal(ec) {
		t.Fatal("the key file was not read back")
	}
	csr, err := csrFor(key, "example.com")
	if err != nil || csr == "" {
		t.Fatalf("csr: %v", err)
	}
}
