package sshscan

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestHostKeyCaptureAbortsBeforeAuthentication(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	var authAttempted bool
	var authMu sync.Mutex
	serverCfg := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			authMu.Lock()
			authAttempted = true
			authMu.Unlock()
			return nil, errors.New("no password auth")
		},
	}
	serverCfg.AddHostKey(signer)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		sc, _, _, err := ssh.NewServerConn(conn, serverCfg)
		if sc != nil {
			_ = sc.Close()
		}
		serverDone <- err
	}()

	clientConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = clientConn.SetDeadline(time.Now().Add(3 * time.Second))

	var captured ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:              "key-scanner",
		Auth:              []ssh.AuthMethod{},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			captured = key
			return errHostKeyCaptured
		},
	}
	_, _, _, clientErr := ssh.NewClientConn(clientConn, listener.Addr().String(), cfg)
	_ = clientConn.Close()

	select {
	case srvErr := <-serverDone:
		t.Logf("server result: %v", srvErr)
	case <-time.After(2 * time.Second):
		t.Fatal("server handshake did not finish after client abort")
	}
	if captured == nil {
		t.Fatalf("host key was not captured; client error: %v", clientErr)
	}
	if clientErr == nil {
		t.Fatal("expected the callback error to abort the handshake")
	}
	authMu.Lock()
	defer authMu.Unlock()
	if authAttempted {
		t.Fatal("client sent a user authentication request after the host key callback")
	}
}
