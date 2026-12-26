package tlsinbound

import (
	"bytes"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func TestSalamanderRoundTripAndWireVector(t *testing.T) {
	key := []byte("my-salamander-test-key-2026")
	obfs, err := NewSalamanderObfuscator(key)
	if err != nil {
		t.Fatalf("NewSalamanderObfuscator: %v", err)
	}

	plain := bytes.Repeat([]byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0xab, 0xcd}, 10)
	enc := make([]byte, len(plain)+SalamanderSaltLen)
	n := obfs.ObfuscateTo(plain, enc)
	if n != len(plain)+SalamanderSaltLen {
		t.Fatalf("unexpected encoded length %d", n)
	}

	// Verify exact Hysteria2 Salamander wire specification:
	// salt (8 bytes) || (payload XOR repeat(BLAKE2b-256(key || salt)))
	salt := enc[:SalamanderSaltLen]
	h, _ := blake2b.New256(nil)
	h.Write(key)
	h.Write(salt)
	mask := h.Sum(nil)
	for i, b := range plain {
		if enc[SalamanderSaltLen+i] != (b ^ mask[i%32]) {
			t.Fatalf("wire mismatch at byte %d", i)
		}
	}

	dec := make([]byte, len(plain))
	dn := obfs.DeobfuscateTo(enc[:n], dec)
	if dn != len(plain) || !bytes.Equal(dec[:dn], plain) {
		t.Fatalf("deobfuscated payload mismatch: len=%d", dn)
	}

	// Verify two calls produce distinct salts and distinct wire bytes.
	enc2 := make([]byte, len(plain)+SalamanderSaltLen)
	obfs.ObfuscateTo(plain, enc2)
	if bytes.Equal(enc[:SalamanderSaltLen], enc2[:SalamanderSaltLen]) {
		t.Fatal("expected distinct salts across packets")
	}

	// Short packet (<= salt len) must safely return 0 without panic.
	if got := obfs.DeobfuscateTo([]byte{1, 2, 3, 4}, dec); got != 0 {
		t.Fatalf("expected 0 for short packet, got %d", got)
	}
	if got := obfs.DeobfuscateTo(make([]byte, SalamanderSaltLen), dec); got != 0 {
		t.Fatalf("expected 0 for salt-only packet, got %d", got)
	}
}

func TestConfigObfsAndProbeBanValidation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Name = "shared"
	cfg.QUICObfsMode = "required"
	cfg.QUICObfsKey = "abc"
	if err := cfg.Normalize(); err == nil {
		t.Fatal("expected short obfs key to fail")
	}
	cfg.QUICObfsKey = "strong-key-123456"
	cfg.ProbeBanThreshold = 2
	if err := cfg.Normalize(); err == nil {
		t.Fatal("expected threshold < 3 to fail")
	}
	cfg.ProbeBanThreshold = 6
	cfg.ProbeBanSeconds = 600
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}
}
