package sshscan

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func ed25519AuthorizedKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " test@example"
}

func TestAnalyzeEd25519(t *testing.T) {
	key := ed25519AuthorizedKey(t)
	info, err := AnalyzeInput(key)
	if err != nil {
		t.Fatal(err)
	}
	if info.Type != ssh.KeyAlgoED25519 || info.Bits != 256 {
		t.Fatalf("unexpected key: %+v", info)
	}
	if info.Grade != "A+" {
		t.Fatalf("expected A+, got %s: %s", info.Grade, info.Summary)
	}
	if !strings.HasPrefix(info.FingerprintSHA256, "SHA256:") {
		t.Fatal("missing SHA-256 fingerprint")
	}
}

func TestAnalyzeWeakRSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	info, err := AnalyzeInput(string(ssh.MarshalAuthorizedKey(pub)))
	if err != nil {
		t.Fatal(err)
	}
	if info.Grade != "F" {
		t.Fatalf("weak RSA should be F, got %s", info.Grade)
	}
	found := false
	for _, f := range info.Findings {
		if f.ID == "ssh.rsa_size" && f.Status == "fail" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing weak RSA finding")
	}
}

func TestPrivateKeyRejected(t *testing.T) {
	for _, input := range []string{
		"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
		"-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
		"PuTTY-User-Key-File-2: ssh-rsa",
	} {
		if _, _, _, _, err := ParsePublicKey(input); err == nil || !strings.Contains(err.Error(), "private key") {
			t.Fatalf("expected private key rejection for %q, got %v", input[:20], err)
		}
	}
}

func TestPKIXPEM(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	info, err := AnalyzeInput(string(pemBytes))
	if err != nil {
		t.Fatal(err)
	}
	if info.Type != ssh.KeyAlgoED25519 || info.Format != "PKIX-PEM" {
		t.Fatalf("unexpected PKIX result: %+v", info)
	}
}

func TestRFC4716(t *testing.T) {
	key := ed25519AuthorizedKey(t)
	fields := strings.Fields(key)
	body := "---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"rfc test\"\n" + fields[1] + "\n---- END SSH2 PUBLIC KEY ----"
	info, err := AnalyzeInput(body)
	if err != nil {
		t.Fatal(err)
	}
	if info.Format != "RFC4716" || info.Comment != "rfc test" {
		t.Fatalf("unexpected RFC4716 result: %+v", info)
	}
}
