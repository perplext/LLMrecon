package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// VerifyUpdate used to call a placeholder verifier that accepted any
// signature, and skipped unsigned updates even with a key configured.
func TestVerifyUpdate_ChecksSignatures(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	content := []byte("stand-in update payload")
	path := filepath.Join(t.TempDir(), "update.bin")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	checksum := hex.EncodeToString(sum[:])
	key := base64.StdEncoding.EncodeToString(pub)
	good := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, content))
	bad := base64.StdEncoding.EncodeToString(ed25519.Sign(otherPriv, content))

	if err := VerifyUpdate(path, checksum, good, key); err != nil {
		t.Errorf("valid signature rejected: %v", err)
	}
	if err := VerifyUpdate(path, checksum, bad, key); err == nil {
		t.Error("signature from another key accepted")
	}
	if err := VerifyUpdate(path, checksum, "", key); err == nil {
		t.Error("unsigned update accepted with a public key configured")
	}
	if err := VerifyUpdate(path, checksum, "", ""); err != nil {
		t.Errorf("checksum-only verification (no key configured) failed: %v", err)
	}
	rep, err := VerifyIntegrity(path, checksum, bad, key)
	if err != nil || rep.SignatureValid {
		t.Errorf("VerifyIntegrity: err=%v SignatureValid=%v, want invalid", err, rep.SignatureValid)
	}
}
