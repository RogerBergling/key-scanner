package mailer

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"mime"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/RogerBergling/key-scanner/internal/model"
)

func testMailer(includeJSON bool) *Mailer {
	return &Mailer{
		cfg: Config{
			Enabled:       true,
			Host:          "smtp.example.test",
			Port:          587,
			From:          "key-scanner@example.test",
			To:            []string{"security@example.test"},
			TLS:           "starttls",
			SubjectPrefix: "[key-scanner]",
			IncludeJSON:   includeJSON,
		},
		from: &mail.Address{Address: "key-scanner@example.test"},
		to:   []*mail.Address{{Address: "security@example.test"}},
	}
}

func TestBuildMessageIncludesFindingsAndAttachment(t *testing.T) {
	m := testMailer(true)
	result := []byte(`{"grade":"A","target":"example.com"}`)
	msg, err := m.buildMessage(job{
		scan: model.Scan{
			ID:        "scan_test",
			Kind:      "tls",
			Target:    "example.com",
			Status:    "ok",
			Grade:     "A",
			Score:     98,
			Summary:   "Trusted chain",
			CreatedAt: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC),
		},
		resultJSON: result,
		findings: []model.Finding{{
			ID: "headers.csp", Title: "CSP is present", Status: "pass", Severity: "info", Detail: "Header seen.",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	text := string(msg)
	headerBlock, _, _ := strings.Cut(text, "\r\n\r\n")
	subjectLine := ""
	for _, line := range strings.Split(headerBlock, "\r\n") {
		if strings.HasPrefix(line, "Subject: ") {
			subjectLine = strings.TrimPrefix(line, "Subject: ")
		}
	}
	subject, err := new(mime.WordDecoder).DecodeHeader(subjectLine)
	if err != nil || subject != "[key-scanner] TLS live scan: example.com — A" {
		t.Fatalf("unexpected subject %q (%v)", subject, err)
	}
	for _, want := range []string{
		"Content-Type: multipart/mixed",
		"filename=\"scan.json\"",
		"Trusted chain",
		"CSP is present",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("message missing %q", want)
		}
	}
	if !strings.Contains(text, base64.StdEncoding.EncodeToString(result)) {
		t.Fatal("JSON attachment not base64 encoded")
	}
}

func TestBuildMessageHeaderInjectionIsNeutralized(t *testing.T) {
	m := testMailer(false)
	msg, err := m.buildMessage(job{
		scan: model.Scan{
			ID: "scan_test", Kind: "tls", Target: "example.com\r\nBcc: attacker@example.test",
			Status: "ok", Grade: "A", Score: 98, CreatedAt: time.Now().UTC(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	headerBlock, _, _ := strings.Cut(string(msg), "\r\n\r\n")
	if strings.Contains(headerBlock, "\r\nBcc:") {
		t.Fatal("header injection was not neutralized")
	}
	if bytes.Contains(msg, []byte("filename=\"scan.json\"")) {
		t.Fatal("JSON attachment should be omitted when disabled")
	}
}

func TestKindLabel(t *testing.T) {
	if kindLabel("tls") != "TLS live" || kindLabel("ssh-key") != "SSH key" || kindLabel("convert") != "convert" {
		t.Fatal("unexpected kind labels")
	}
}

func TestSendSMTPPlainRelay(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	received := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewScanner(conn)
		writer := bufio.NewWriter(conn)
		send := func(line string) { _, _ = writer.WriteString(line + "\r\n"); _ = writer.Flush() }
		send("220 localhost ESMTP")
		inData := false
		var body strings.Builder
		for reader.Scan() {
			line := reader.Text()
			if inData {
				if line == "." {
					inData = false
					received <- body.String()
					send("250 OK")
					continue
				}
				body.WriteString(line)
				body.WriteString("\n")
				continue
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				send("250-localhost")
				send("250 OK")
			case strings.HasPrefix(line, "MAIL FROM:"), strings.HasPrefix(line, "RCPT TO:"):
				send("250 OK")
			case line == "DATA":
				inData = true
				send("354 End data with <CR><LF>.<CR><LF>")
			case line == "QUIT":
				send("221 Bye")
				return
			default:
				send("250 OK")
			}
		}
	}()

	addr := listener.Addr().(*net.TCPAddr)
	m := &Mailer{
		cfg: Config{
			Host: "127.0.0.1", Port: addr.Port, TLS: "none", Helo: "localhost",
			SubjectPrefix: "[key-scanner]", Timeout: 2 * time.Second,
		},
		from: &mail.Address{Address: "key-scanner@example.test"},
		to:   []*mail.Address{{Address: "security@example.test"}},
	}
	err = m.send(context.Background(), job{
		scan: model.Scan{
			ID: "scan_test", Kind: "tls", Target: "example.com", Status: "ok",
			Grade: "A", Score: 98, Summary: "Trusted chain", CreatedAt: time.Now().UTC(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case data := <-received:
		if !strings.Contains(data, "Subject:") || !strings.Contains(data, "example.com") {
			t.Fatalf("unexpected SMTP body: %s", data[:min(len(data), 500)])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SMTP server did not receive the message")
	}
}
