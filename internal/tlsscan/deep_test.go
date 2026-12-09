package tlsscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/RogerBergling/key-scanner/internal/netguard"
)

func makeCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func makeCRL(t *testing.T, ca *x509.Certificate, key *ecdsa.PrivateKey, revoked *big.Int) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().Add(-time.Hour),
		NextUpdate: time.Now().Add(time.Hour),
	}
	if revoked != nil {
		tmpl.RevokedCertificateEntries = []x509.RevocationListEntry{{
			SerialNumber:   revoked,
			RevocationTime: time.Now().Add(-time.Minute),
		}}
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

func TestDeepCRLFetchAndRevocation(t *testing.T) {
	ca, key := makeCA(t)
	crlPEM := makeCRL(t, ca, key, big.NewInt(99))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pkix-crl")
		_, _ = w.Write(crlPEM)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	guard := netguard.New([]int{urlPort(u)}, time.Second)
	guard.AllowPrivate = true

	leaf := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		CRLDistributionPoints: []string{srv.URL + "/test.crl"},
	}
	got := checkCRL(context.Background(), guard, leaf, ca)
	if got.Status != "good" {
		t.Fatalf("expected good CRL status, got %+v", got)
	}

	leaf.SerialNumber = big.NewInt(99)
	got = checkCRL(context.Background(), guard, leaf, ca)
	if got.Status != "revoked" {
		t.Fatalf("expected revoked CRL status, got %+v", got)
	}
}

func TestDeepCRLRequiresIssuer(t *testing.T) {
	ca, key := makeCA(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(makeCRL(t, ca, key, nil))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	guard := netguard.New([]int{urlPort(u)}, time.Second)
	guard.AllowPrivate = true
	leaf := &x509.Certificate{SerialNumber: big.NewInt(42), CRLDistributionPoints: []string{srv.URL}}
	got := checkCRL(context.Background(), guard, leaf, nil)
	if got.Status != "unavailable" || got.Error == "" {
		t.Fatalf("expected unavailable without issuer, got %+v", got)
	}
}
