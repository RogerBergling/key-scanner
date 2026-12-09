package sshscan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/RogerBergling/key-scanner/internal/model"
	"golang.org/x/crypto/ssh"
)

func TestAnalyzeSecurityKeyECDSA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blob := ssh.Marshal(struct {
		KeyType     string
		Curve       string
		PublicKey   []byte
		Application string
	}{
		KeyType:     ssh.KeyAlgoSKECDSA256,
		Curve:       "nistp256",
		PublicKey:   elliptic.Marshal(key.Curve, key.X, key.Y),
		Application: "ssh:",
	})
	line := ssh.KeyAlgoSKECDSA256 + " " + base64.StdEncoding.EncodeToString(blob)
	info, err := AnalyzeInput(line)
	if err != nil {
		t.Fatal(err)
	}
	if info.Type != ssh.KeyAlgoSKECDSA256 {
		t.Fatalf("unexpected type %q", info.Type)
	}
	if !hasInfoFinding(info.Findings, "ssh.sk") {
		t.Fatalf("expected ssh.sk finding, got %+v", info.Findings)
	}
}

func hasInfoFinding(findings []model.Finding, id string) bool {
	for _, f := range findings {
		if f.ID == id {
			return true
		}
	}
	return false
}
