package certtool

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func makeCSR(t *testing.T) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "www.example.com"},
		DNSNames: []string{"www.example.com", "example.com"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}), key
}

func makeCertificate(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "www.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		DNSNames:     []string{"www.example.com", "example.com"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	_ = cert
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestAnalyzeCSR(t *testing.T) {
	csr, key := makeCSR(t)
	cert := makeCertificate(t, key)
	res, err := AnalyzeCSR(csr, cert, "www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !res.SignatureValid || res.CertMatch == nil || !*res.CertMatch {
		t.Fatalf("expected valid matching CSR, got %+v", res)
	}
	if res.CertHostnameOK == nil || !*res.CertHostnameOK {
		t.Fatal("expected hostname match")
	}
	if res.Grade == "F" {
		t.Fatalf("valid CSR should not be F: %s", res.Summary)
	}
	if !strings.Contains(res.Summary, "CSR") {
		t.Fatalf("summary should be CSR-specific: %s", res.Summary)
	}

	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherCert := makeCertificate(t, otherKey)
	res, err = AnalyzeCSR(csr, otherCert, "www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if res.CertMatch == nil || *res.CertMatch {
		t.Fatal("expected mismatch")
	}
}

func TestCSRRejectsPrivateKey(t *testing.T) {
	_, err := AnalyzeCSR([]byte("-----BEGIN EC PRIVATE KEY-----\nabc\n-----END EC PRIVATE KEY-----"), nil, "")
	if err == nil || !strings.Contains(err.Error(), "private keys") {
		t.Fatalf("expected private key rejection, got %v", err)
	}
}

func TestConvertCertificateAndPrivateRejection(t *testing.T) {
	csr, key := makeCSR(t)
	cert := makeCertificate(t, key)
	res, err := Convert(cert)
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != "certificate-chain" || res.Count != 1 || !strings.Contains(res.PEM, "BEGIN CERTIFICATE") {
		t.Fatalf("unexpected conversion: %+v", res)
	}
	if len(res.Commands) == 0 {
		t.Fatal("expected OpenSSL commands")
	}

	if _, err := Convert([]byte("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----")); err == nil {
		t.Fatal("expected private key rejection")
	}
	if _, err := Convert(csr); err != nil {
		t.Fatal(err)
	}
}

func TestConvertPKCS7(t *testing.T) {
	const b64 = "MIICAgYJKoZIhvcNAQcCoIIB8zCCAe8CAQExADALBgkqhkiG9w0BBwGgggHXMIIB0zCCAXigAwIBAgIUAIEh/KYqg/8emNQqfNFGU2qzBw8wCgYIKoZIzj0EAwIwGjEYMBYGA1UEAwwPbGFiLmV4YW1wbGUuY29tMB4XDTI2MTIwOTEwMDgxOVoXDTI3MDMwOTEwMDgxOVowGjEYMBYGA1UEAwwPbGFiLmV4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEiLVVjApz7zEdITTfLdloVX6VC5eRL8tSr6qeuoXfne28RSRrW3/Te0zlGD9qpVy4uXOdpE9uzN6MJKUdcnEo1qOBmzCBmDAdBgNVHQ4EFgQUapLI1u+GKh3xOmbTz5PoFsF/xVkwHwYDVR0jBBgwFoAUapLI1u+GKh3xOmbTz5PoFsF/xVkwDwYDVR0TAQH/BAUwAwEB/zAgBgNVHREEGTAXgg9sYWIuZXhhbXBsZS5jb22HBH8AAAEwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAoGCCqGSM49BAMCA0kAMEYCIQCRTPieR46tXO8HKjHz82DSMg7U47HZaNdyAzb0ENK1dwIhAOKadoffIv9+qxQ9fQsIEzunWEjxEvH5Z1tinmVuhRHtMQA="
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Convert(data)
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != "certificate-chain" || res.Count != 1 {
		t.Fatalf("unexpected PKCS#7 conversion: %+v", res)
	}
	if !strings.Contains(res.PEM, "BEGIN CERTIFICATE") {
		t.Fatal("missing PEM output")
	}
}
