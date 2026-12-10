package tlsscan

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DNSInfo is the DNS policy view gathered during a deep scan. DNSSEC here means
// "DS/DNSKEY records observed or resolver AD flag", not a full local chain
// validation. DANE/TLSA matching is reported but not asserted.
type DNSInfo struct {
	CAA     []CAARecord   `json:"caa,omitempty"`
	DS      bool          `json:"ds"`
	DNSKEY  bool          `json:"dnskey"`
	AD      bool          `json:"authenticated_data,omitempty"`
	DNSSEC  string        `json:"dnssec,omitempty"`
	TLSA    []TLSARecord  `json:"tlsa,omitempty"`
	SSHFP   []SSHFPRecord `json:"sshfp,omitempty"`
	Queries int           `json:"queries"`
	Error   string        `json:"error,omitempty"`
}

type CAARecord struct {
	Flags uint8  `json:"flags"`
	Tag   string `json:"tag"`
	Value string `json:"value"`
}

type TLSARecord struct {
	Usage        uint8  `json:"usage"`
	Selector     uint8  `json:"selector"`
	MatchingType uint8  `json:"matching_type"`
	Data         string `json:"data"`
}

type SSHFPRecord struct {
	Algorithm   uint8  `json:"algorithm"`
	Type        uint8  `json:"type"`
	Fingerprint string `json:"fingerprint"`
}

func lookupDNS(ctx context.Context, host string, port int) *DNSInfo {
	info := &DNSInfo{}
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || len(cfg.Servers) == 0 {
		info.Error = "could not read a DNS resolver from /etc/resolv.conf"
		return info
	}
	server := net.JoinHostPort(cfg.Servers[0], cfg.Port)
	client := &dns.Client{Timeout: 5 * time.Second}
	queries := 0
	query := func(name string, qtype uint16) (*dns.Msg, error) {
		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(name), qtype)
		msg.SetEdns0(1232, true)
		queries++
		resp, _, err := client.ExchangeContext(ctx, msg, server)
		if err == nil && resp != nil && resp.Truncated {
			tcp := &dns.Client{Net: "tcp", Timeout: 5 * time.Second}
			queries++
			resp, _, err = tcp.ExchangeContext(ctx, msg, server)
		}
		return resp, err
	}

	caaOwner, caaRRs := lookupAtOrParent(query, host, dns.TypeCAA)
	_ = caaOwner
	for _, rr := range caaRRs {
		if r, ok := rr.(*dns.CAA); ok {
			info.CAA = append(info.CAA, CAARecord{Flags: r.Flag, Tag: r.Tag, Value: r.Value})
		}
	}

	_, dsRRs := lookupAtOrParent(query, host, dns.TypeDS)
	_, dnskeyRRs := lookupAtOrParent(query, host, dns.TypeDNSKEY)
	info.DS = len(dsRRs) > 0
	info.DNSKEY = len(dnskeyRRs) > 0
	if resp, err := query(host, dns.TypeCAA); err == nil && resp != nil {
		info.AD = resp.AuthenticatedData
	}

	tlsaName := fmt.Sprintf("_%d._tcp.%s", port, dns.Fqdn(host))
	if resp, err := query(tlsaName, dns.TypeTLSA); err == nil && resp != nil {
		for _, rr := range resp.Answer {
			if r, ok := rr.(*dns.TLSA); ok {
				info.TLSA = append(info.TLSA, TLSARecord{
					Usage: r.Usage, Selector: r.Selector, MatchingType: r.MatchingType, Data: r.Certificate,
				})
			}
		}
	}
	if resp, err := query(host, dns.TypeSSHFP); err == nil && resp != nil {
		for _, rr := range resp.Answer {
			if r, ok := rr.(*dns.SSHFP); ok {
				info.SSHFP = append(info.SSHFP, SSHFPRecord{Algorithm: r.Algorithm, Type: r.Type, Fingerprint: r.FingerPrint})
			}
		}
	}

	switch {
	case info.AD:
		info.DNSSEC = "resolver validated (AD=1)"
	case info.DS && info.DNSKEY:
		info.DNSSEC = "DS and DNSKEY present (not fully validated)"
	case info.DS:
		info.DNSSEC = "DS present, DNSKEY missing"
	default:
		info.DNSSEC = "no DS observed"
	}
	info.Queries = queries
	return info
}

func lookupAtOrParent(query func(string, uint16) (*dns.Msg, error), host string, qtype uint16) (string, []dns.RR) {
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	for i := 0; i < len(labels)-1; i++ {
		name := strings.Join(labels[i:], ".")
		resp, err := query(name, qtype)
		if err != nil || resp == nil {
			continue
		}
		var matching []dns.RR
		for _, rr := range resp.Answer {
			if rr.Header().Rrtype == qtype {
				matching = append(matching, rr)
			}
		}
		if len(matching) > 0 {
			return name, matching
		}
	}
	return "", nil
}
