package sshscan

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RogerBergling/key-scanner/internal/model"
	"github.com/RogerBergling/key-scanner/internal/netguard"
	"golang.org/x/crypto/ssh"
)

// HostResult is the output of a live SSH host-key probe.
type HostResult struct {
	Target     string          `json:"target"`
	Address    string          `json:"address"`
	IPs        []string        `json:"ips"`
	Banner     string          `json:"banner,omitempty"`
	Software   string          `json:"software,omitempty"`
	Keys       []HostKeyInfo   `json:"host_keys"`
	Kex        KexInfo         `json:"kex"`
	Grade      string          `json:"grade"`
	Score      int             `json:"score"`
	Summary    string          `json:"summary"`
	Findings   []model.Finding `json:"findings"`
	DurationMS int64           `json:"duration_ms"`
	Notes      []string        `json:"notes,omitempty"`
}

// HostKeyInfo is one unique host key, with every algorithm that offered it.
type HostKeyInfo struct {
	Type              string   `json:"type"`
	Bits              int      `json:"bits"`
	FingerprintSHA256 string   `json:"fingerprint_sha256"`
	FingerprintMD5    string   `json:"fingerprint_md5"`
	Algorithms        []string `json:"algorithms"`
}

// KexInfo shows the server's advertised SSH algorithms and HASSH-style
// fingerprints for asset tracking.
type KexInfo struct {
	KexAlgorithms  []string `json:"kex_algorithms,omitempty"`
	HostKeyAlgs    []string `json:"host_key_algorithms,omitempty"`
	EncryptionC2S  []string `json:"encryption_c2s,omitempty"`
	EncryptionS2C  []string `json:"encryption_s2c,omitempty"`
	MACC2S         []string `json:"mac_c2s,omitempty"`
	MACS2C         []string `json:"mac_s2c,omitempty"`
	CompressionC2S []string `json:"compression_c2s,omitempty"`
	CompressionS2C []string `json:"compression_s2c,omitempty"`
	PostQuantumKex []string `json:"post_quantum_kex,omitempty"`
	HASSH          string   `json:"hassh,omitempty"`
	HASSHServer    string   `json:"hassh_server,omitempty"`
}

// ScanHost probes a host's SSH service without authenticating. It tries each
// host-key algorithm separately so the result shows every key the server
// offers.
func ScanHost(ctx context.Context, guard *netguard.Guard, raw string, timeout time.Duration) (*HostResult, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()

	target, err := guard.ParseTarget(scanCtx, raw, 22)
	if err != nil {
		return nil, err
	}
	result := &HostResult{Target: target.Host, Address: target.Address()}
	for _, ip := range target.IPs {
		result.IPs = append(result.IPs, ip.String())
	}

	algorithms := []string{
		ssh.KeyAlgoED25519,
		ssh.KeyAlgoECDSA256,
		ssh.KeyAlgoECDSA384,
		ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoRSASHA512,
		ssh.KeyAlgoRSASHA256,
		ssh.KeyAlgoRSA,
		ssh.KeyAlgoDSA,
	}
	type probeResult struct {
		algorithm string
		key       ssh.PublicKey
		banner    string
		kex       *KexInfo
		err       error
	}
	jobs := make(chan string)
	results := make(chan probeResult, len(algorithms))
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for alg := range jobs {
				key, banner, kex, err := probeHostKey(scanCtx, guard, target, alg)
				results <- probeResult{algorithm: alg, key: key, banner: banner, kex: kex, err: err}
			}
		}()
	}
	go func() {
		for _, alg := range algorithms {
			jobs <- alg
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	unique := map[string]*HostKeyInfo{}
	var banner string
	var kex *KexInfo
	connected := false
	var probeErrors []string
	for r := range results {
		if r.banner != "" {
			connected = true
			if banner == "" {
				banner = r.banner
			}
		}
		if r.kex != nil && kex == nil {
			kex = r.kex
		}
		if r.key == nil {
			if r.err != nil {
				probeErrors = append(probeErrors, r.algorithm+": "+r.err.Error())
			}
			continue
		}
		connected = true
		fp := ssh.FingerprintSHA256(r.key)
		if existing, ok := unique[fp]; ok {
			existing.Algorithms = append(existing.Algorithms, r.algorithm)
			continue
		}
		unique[fp] = &HostKeyInfo{
			Type:              r.key.Type(),
			Bits:              keyBits(r.key),
			FingerprintSHA256: fp,
			FingerprintMD5:    ssh.FingerprintLegacyMD5(r.key),
			Algorithms:        []string{r.algorithm},
		}
	}
	for _, k := range unique {
		sort.Strings(k.Algorithms)
		result.Keys = append(result.Keys, *k)
	}
	sort.Slice(result.Keys, func(i, j int) bool {
		if result.Keys[i].Type != result.Keys[j].Type {
			return result.Keys[i].Type < result.Keys[j].Type
		}
		return result.Keys[i].FingerprintSHA256 < result.Keys[j].FingerprintSHA256
	})
	result.Banner = truncateText(banner, 512)
	result.Software = truncateText(softwareFromBanner(banner), 256)
	if kex != nil {
		result.Kex = *kex
	}
	if !connected {
		return nil, fmt.Errorf("could not reach SSH service at %s: %s", target.Address(), strings.Join(probeErrors, "; "))
	}
	result.Notes = append(result.Notes, "Only key exchange and host-key algorithms were probed; the handshake aborts after the host key. No username, credentials, command, or file transfer was sent.")

	if len(result.Keys) == 0 {
		result.Findings = append(result.Findings, finding("ssh.no_hostkey", "Host", "No host key could be obtained", "critical", "fail",
			"The service answered but did not complete a key exchange for any supported host-key algorithm.", "Verify the SSH server configuration and allowed algorithms."))
	} else {
		result.Findings = append(result.Findings, finding("ssh.hostkeys", "Host", "Host keys retrieved", "info", "pass",
			fmt.Sprintf("%d unique host key(s) found.", len(result.Keys)), ""))
	}
	result.Findings = append(result.Findings, hostKeyFindings(result.Keys)...)
	result.Findings = append(result.Findings, kexFindings(result.Kex)...)
	result.Findings = append(result.Findings, bannerFindings(result.Banner)...)
	result.Findings = dedupeFindings(result.Findings)
	result.Grade, result.Score, result.Summary = grade(result.Findings, len(result.Keys) > 0)
	result.DurationMS = time.Since(start).Milliseconds()
	result.Findings = sortSSHFindings(result.Findings)
	return result, nil
}

// errHostKeyCaptured deliberately aborts the SSH handshake immediately after
// the host key is received. It prevents x/crypto/ssh from sending a userauth
// request, so the server does not log "Invalid user key-scanner" for every
// algorithm probe. No password, key, or session is ever attempted.
var errHostKeyCaptured = errors.New("host key captured")

func probeHostKey(ctx context.Context, guard *netguard.Guard, target netguard.Target, algorithm string) (ssh.PublicKey, string, *KexInfo, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	var lastErr error
	for _, ip := range target.IPs {
		conn, err := guard.DialIP(attemptCtx, ip, target.Port)
		if err != nil {
			lastErr = err
			continue
		}
		deadline, _ := attemptCtx.Deadline()
		_ = conn.SetDeadline(deadline)
		rec := &recordingConn{Conn: conn}
		var captured ssh.PublicKey
		cfg := &ssh.ClientConfig{
			User:              "key-scanner",
			Auth:              []ssh.AuthMethod{},
			HostKeyAlgorithms: []string{algorithm},
			HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
				captured = key
				return errHostKeyCaptured
			},
			ClientVersion: "SSH-2.0-key-scanner_1.0",
			Timeout:       5 * time.Second,
		}
		clientConn, _, _, err := ssh.NewClientConn(rec, target.Address(), cfg)
		if clientConn != nil {
			_ = clientConn.Close()
		}
		_ = conn.Close()
		banner := parseBanner(rec.Bytes())
		kex := parseKex(rec.Bytes())
		if captured != nil {
			return captured, banner, kex, nil
		}
		if err != nil {
			lastErr = err
		}
		if banner != "" {
			// The service is reachable but rejected this algorithm. Keep the
			// banner/kex so the caller can still report the host.
			return nil, banner, kex, err
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no address reachable")
	}
	return nil, "", nil, lastErr
}

type recordingConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if c.buf.Len() < 128*1024 {
			_, _ = c.buf.Write(p[:n])
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *recordingConn) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...)
}

func parseBanner(data []byte) string {
	i := bytes.IndexByte(data, '\n')
	if i < 0 {
		return ""
	}
	line := strings.TrimSpace(string(data[:i]))
	if !strings.HasPrefix(line, "SSH-") {
		return ""
	}
	return line
}

func softwareFromBanner(banner string) string {
	parts := strings.SplitN(banner, "-", 3)
	if len(parts) == 3 {
		return parts[2]
	}
	return banner
}

func parseKex(data []byte) *KexInfo {
	idx := bytes.IndexByte(data, '\n')
	if idx < 0 {
		return nil
	}
	rest := data[idx+1:]
	for len(rest) >= 4 {
		packetLen := int(binary.BigEndian.Uint32(rest[:4]))
		if packetLen < 6 || packetLen > 256*1024 || 4+packetLen > len(rest) {
			return nil
		}
		padding := int(rest[4])
		payloadEnd := 4 + packetLen - padding
		if payloadEnd <= 5 || payloadEnd > len(rest) {
			return nil
		}
		payload := rest[5:payloadEnd]
		if len(payload) > 0 && payload[0] == 20 {
			return parseKexInit(payload)
		}
		rest = rest[4+packetLen:]
	}
	return nil
}

func parseKexInit(payload []byte) *KexInfo {
	if len(payload) < 17+4 {
		return nil
	}
	p := payload[17:] // message type + 16-byte cookie
	readNameList := func() ([]string, bool) {
		if len(p) < 4 {
			return nil, false
		}
		n := int(binary.BigEndian.Uint32(p[:4]))
		p = p[4:]
		if n < 0 || n > len(p) {
			return nil, false
		}
		s := string(p[:n])
		p = p[n:]
		if s == "" {
			return nil, true
		}
		return strings.Split(s, ","), true
	}
	var lists [10][]string
	for i := 0; i < 10; i++ {
		l, ok := readNameList()
		if !ok {
			return nil
		}
		lists[i] = l
	}
	info := &KexInfo{
		KexAlgorithms:  lists[0],
		HostKeyAlgs:    lists[1],
		EncryptionC2S:  lists[2],
		EncryptionS2C:  lists[3],
		MACC2S:         lists[4],
		MACS2C:         lists[5],
		CompressionC2S: lists[6],
		CompressionS2C: lists[7],
	}
	info.HASSH = md5Hex(strings.Join([]string{
		strings.Join(lists[0], ","), strings.Join(lists[2], ","),
		strings.Join(lists[4], ","), strings.Join(lists[6], ","),
	}, ";"))
	info.HASSHServer = md5Hex(strings.Join([]string{
		strings.Join(lists[0], ","), strings.Join(lists[1], ","),
		strings.Join(lists[3], ","), strings.Join(lists[5], ","),
		strings.Join(lists[7], ","),
	}, ";"))
	info.KexAlgorithms = capList(info.KexAlgorithms, 64)
	info.HostKeyAlgs = capList(info.HostKeyAlgs, 64)
	info.EncryptionC2S = capList(info.EncryptionC2S, 64)
	info.EncryptionS2C = capList(info.EncryptionS2C, 64)
	info.MACC2S = capList(info.MACC2S, 64)
	info.MACS2C = capList(info.MACS2C, 64)
	info.CompressionC2S = capList(info.CompressionC2S, 16)
	info.CompressionS2C = capList(info.CompressionS2C, 16)
	info.PostQuantumKex = quantumKexAlgorithms(info.KexAlgorithms)
	return info
}

// quantumKexAlgorithms returns the advertised SSH key-exchange algorithms that
// combine a post-quantum KEM with a classical group. OpenSSH calls these
// sntrup761x25519-sha512 (9.0+) and mlkem768x25519-sha256 (9.9+).
func quantumKexAlgorithms(list []string) []string {
	var out []string
	for _, a := range list {
		lower := strings.ToLower(a)
		if strings.HasPrefix(lower, "mlkem") || strings.HasPrefix(lower, "sntrup") ||
			(strings.Contains(lower, "mlkem") && strings.Contains(lower, "x25519")) {
			out = append(out, a)
		}
	}
	return out
}

func capList(in []string, max int) []string {
	if len(in) > max {
		in = in[:max]
	}
	out := make([]string, 0, len(in))
	for _, v := range in {
		out = append(out, truncateText(v, 128))
	}
	return out
}

// md5Hex computes the documented HASSH fingerprint, not an authentication tag.
// #nosec G401 -- HASSH is a public asset fingerprint and does not provide security.
func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func hostKeyFindings(keys []HostKeyInfo) []model.Finding {
	var out []model.Finding
	var algorithms []string
	hasEd25519, hasECDSA := false, false
	for _, k := range keys {
		algorithms = append(algorithms, k.Algorithms...)
		switch {
		case k.Type == ssh.KeyAlgoED25519:
			hasEd25519 = true
			out = append(out, finding("ssh.host_ed25519", "Host key", "Ed25519 host key offered", "info", "pass",
				k.FingerprintSHA256, ""))
		case strings.HasPrefix(k.Type, "ecdsa-"):
			hasECDSA = true
			out = append(out, finding("ssh.host_ecdsa", "Host key", "ECDSA host key offered", "info", "pass",
				fmt.Sprintf("P-%d %s", k.Bits, k.FingerprintSHA256), ""))
		case strings.HasPrefix(k.Type, "ssh-rsa"):
			switch {
			case k.Bits < 2048:
				out = append(out, finding("ssh.host_rsa_weak", "Host key", "RSA host key is too small", "critical", "fail",
					fmt.Sprintf("RSA %d-bit %s", k.Bits, k.FingerprintSHA256), "Replace with Ed25519 or RSA 3072+."))
			case k.Bits < 3072:
				out = append(out, finding("ssh.host_rsa_legacy", "Host key", "RSA host key is not future-proof", "medium", "warn",
					fmt.Sprintf("RSA %d-bit %s", k.Bits, k.FingerprintSHA256), "Generate an Ed25519 host key (`ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N \"\"`) and rotate it in; if RSA is required, use 3072/4096 bits. Update known_hosts after rotation."))
			default:
				out = append(out, finding("ssh.host_rsa", "Host key", fmt.Sprintf("RSA %d-bit host key offered", k.Bits), "info", "pass",
					k.FingerprintSHA256, ""))
			}
		case k.Type == ssh.KeyAlgoDSA:
			out = append(out, finding("ssh.host_dsa", "Host key", "DSA host key offered", "critical", "fail",
				k.FingerprintSHA256, "Remove all `HostKey` lines for DSA, generate an Ed25519 host key with `ssh-keygen -t ed25519`, add it to `HostKey`, then reload sshd."))
		}
	}
	for _, a := range algorithms {
		switch a {
		case ssh.KeyAlgoRSA:
			out = append(out, finding("ssh.host_rsa_sha1", "Algorithms", "SHA-1 ssh-rsa host-key algorithm is enabled", "high", "fail",
				"The server still advertises ssh-rsa, which uses SHA-1 signatures. OpenSSH 8.8+ disables it by default.",
				"On the server, set `HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256` and remove `ssh-rsa`. Explicitly listing the modern algorithms disables the SHA-1 variant. Reload sshd and rescan."))
		case ssh.KeyAlgoDSA:
			out = append(out, finding("ssh.host_dsa_alg", "Algorithms", "DSA host-key algorithm is enabled", "critical", "fail",
				"ssh-dss is obsolete and disabled in modern OpenSSH.", "Remove DSA `HostKey` entries and regenerate Ed25519/ECDSA host keys; DSA is disabled in modern OpenSSH."))
		}
	}
	if !hasEd25519 && !hasECDSA {
		out = append(out, finding("ssh.no_modern_hostkey", "Host key", "No Ed25519 or ECDSA host key offered", "medium", "warn",
			"Only RSA host keys were found.", "Generate an Ed25519 host key (`ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N \"\"`), add it to `HostKey`, and prefer it in `HostKeyAlgorithms`."))
	}
	return out
}

func kexFindings(k KexInfo) []model.Finding {
	var out []model.Finding
	if len(k.KexAlgorithms) == 0 {
		return out
	}
	var weakKex, weakEnc, weakMAC []string
	for _, a := range k.KexAlgorithms {
		lower := strings.ToLower(a)
		if strings.Contains(lower, "sha1") || strings.Contains(lower, "group1") {
			weakKex = append(weakKex, a)
		}
	}
	for _, a := range append(append([]string{}, k.EncryptionC2S...), k.EncryptionS2C...) {
		lower := strings.ToLower(a)
		if strings.Contains(lower, "3des") || strings.Contains(lower, "arcfour") || strings.Contains(lower, "blowfish") ||
			strings.Contains(lower, "cast128") || lower == "none" {
			weakEnc = append(weakEnc, a)
		}
	}
	for _, a := range append(append([]string{}, k.MACC2S...), k.MACS2C...) {
		lower := strings.ToLower(a)
		if strings.Contains(lower, "md5") || strings.Contains(lower, "sha1-96") || strings.Contains(lower, "umac-64") {
			weakMAC = append(weakMAC, a)
		}
	}
	if len(weakKex) > 0 {
		out = append(out, finding("ssh.weak_kex", "KEX", "Weak key-exchange algorithms are enabled", "high", "fail",
			uniqueJoin(weakKex), "Edit `/etc/ssh/sshd_config`, set `KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512`, remove SHA-1/group1, run `sshd -t`, then reload sshd."))
	}
	if len(weakEnc) > 0 {
		out = append(out, finding("ssh.weak_cipher", "Ciphers", "Weak SSH ciphers are enabled", "high", "fail",
			uniqueJoin(weakEnc), "Edit `/etc/ssh/sshd_config`, set `Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com`, remove 3DES/RC4/Blowfish/CAST/none, run `sshd -t`, then reload sshd."))
	}
	if len(weakMAC) > 0 {
		out = append(out, finding("ssh.weak_mac", "MAC", "Weak SSH MACs are enabled", "medium", "warn",
			uniqueJoin(weakMAC), "Edit `/etc/ssh/sshd_config`, set `MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com`; remove MD5/SHA-1/UMAC-64 entries, run `sshd -t`, then reload sshd. On UDM/UniFi, use supported device configuration because firmware may overwrite sshd_config."))
	}
	pqKex := k.PostQuantumKex
	if len(pqKex) == 0 {
		// Older stored results predate the field; classify what is on hand.
		pqKex = quantumKexAlgorithms(k.KexAlgorithms)
	}
	if len(pqKex) > 0 {
		out = append(out, finding("ssh.pq_kex", "Quantum", "Post-quantum SSH key exchange is available", "info", "pass",
			"Hybrid KEX advertised: "+uniqueJoin(pqKex)+". These combine a post-quantum KEM with X25519 and protect session keys against harvest-now-decrypt-later attacks. Host-key signatures remain classical.",
			""))
	} else {
		out = append(out, finding("ssh.pq_kex_missing", "Quantum", "SSH key exchange is classical only", "low", "warn",
			"The server advertises no ML-KEM or sntrup761 hybrid key exchange, so recorded SSH sessions could be decrypted by a future quantum computer. Host-key signatures are a separate migration and also remain classical.",
			"Upgrade OpenSSH to 9.9+ for `mlkem768x25519-sha256` (or 9.0+ for `sntrup761x25519-sha512@openssh.com`). In `/etc/ssh/sshd_config`, put the hybrid first in `KexAlgorithms`, for example `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256`; run `sshd -t`, reload sshd, then rescan."))
	}
	if len(pqKex) == 0 && !containsAny(k.KexAlgorithms, "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256") {
		out = append(out, finding("ssh.kex_modern", "KEX", "No modern elliptic-curve key exchange advertised", "low", "warn",
			"KEX list: "+strings.Join(k.KexAlgorithms, ", "), "Enable curve25519-sha256 and ECDH as the preferred key exchange; on OpenSSH 9.9+ prefer the hybrid mlkem768x25519-sha256."))
	}
	if !containsAny(k.EncryptionC2S, "chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-gcm@openssh.com") {
		out = append(out, finding("ssh.cipher_aead", "Ciphers", "No AEAD SSH cipher advertised", "low", "warn",
			"Encryption list: "+strings.Join(k.EncryptionC2S, ", "), "Enable chacha20-poly1305 or AES-GCM."))
	}
	if len(weakKex) == 0 && len(weakEnc) == 0 && len(weakMAC) == 0 {
		out = append(out, finding("ssh.algos_ok", "Algorithms", "SSH algorithm lists contain no known weak entries", "info", "pass",
			"Checked KEX, ciphers, and MACs for SHA-1, MD5, 3DES, RC4, and related legacy algorithms.", ""))
	}
	return out
}

var openSSHVersion = regexp.MustCompile(`OpenSSH[_-]([0-9]+)\.([0-9]+)`)

func bannerFindings(banner string) []model.Finding {
	if banner == "" {
		return nil
	}
	var out []model.Finding
	out = append(out, finding("ssh.banner", "Banner", "SSH identification banner", "info", "info", banner, ""))
	if m := openSSHVersion.FindStringSubmatch(banner); len(m) == 3 {
		major, _ := strconv.Atoi(m[1])
		minor, _ := strconv.Atoi(m[2])
		version := fmt.Sprintf("%d.%d", major, minor)
		switch {
		case major < 7:
			out = append(out, finding("ssh.old", "Banner", "Very old OpenSSH version", "high", "fail",
				"Banner reports OpenSSH "+version+". This is end-of-life and has known vulnerabilities.", "Upgrade OpenSSH and the host operating system."))
		case major < 8:
			out = append(out, finding("ssh.old", "Banner", "Old OpenSSH version", "medium", "warn",
				"Banner reports OpenSSH "+version+". It may lack modern defaults and security fixes.", "Upgrade OpenSSH."))
		case major == 8 && minor < 8:
			out = append(out, finding("ssh.old", "Banner", "OpenSSH older than 8.8", "low", "warn",
				"Banner reports OpenSSH "+version+". OpenSSH 8.8 disabled the SHA-1 ssh-rsa signature by default.", "Upgrade to a maintained release."))
		default:
			out = append(out, finding("ssh.version", "Banner", "OpenSSH "+version+" is reasonably current", "info", "pass",
				"Version banners do not prove patch level; verify the vendor security updates too.", ""))
		}
	}
	return out
}

func dedupeFindings(in []model.Finding) []model.Finding {
	best := map[string]model.Finding{}
	order := []string{}
	for _, f := range in {
		key := f.ID
		if existing, ok := best[key]; ok {
			if sevRank(f.Severity) > sevRank(existing.Severity) {
				best[key] = f
			}
			continue
		}
		best[key] = f
		order = append(order, key)
	}
	out := make([]model.Finding, 0, len(order))
	for _, id := range order {
		out = append(out, best[id])
	}
	return out
}

func sortSSHFindings(in []model.Finding) []model.Finding {
	out := append([]model.Finding(nil), in...)
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := sevRank(out[i].Severity), sevRank(out[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func containsAny(list []string, vals ...string) bool {
	for _, a := range list {
		for _, v := range vals {
			if strings.EqualFold(a, v) {
				return true
			}
		}
	}
	return false
}

func uniqueJoin(in []string) string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}
