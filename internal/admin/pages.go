package admin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/RogerBergling/key-scanner/internal/certtool"
	"github.com/RogerBergling/key-scanner/internal/domainfilter"
	"github.com/RogerBergling/key-scanner/internal/id"
	"github.com/RogerBergling/key-scanner/internal/model"
	"github.com/RogerBergling/key-scanner/internal/netguard"
	"github.com/RogerBergling/key-scanner/internal/sshscan"
	"github.com/RogerBergling/key-scanner/internal/store"
	"github.com/RogerBergling/key-scanner/internal/tlsscan"
)

/* ------------------------------------------------------------------ */
/* Dashboard                                                          */
/* ------------------------------------------------------------------ */

type dashboardData struct {
	baseData
	Stats     model.Stats
	MaxHourly int64
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	stats, err := s.store.Stats(r.Context())
	if err != nil {
		http.Error(w, "dashboard unavailable", http.StatusInternalServerError)
		return
	}
	max := int64(1)
	for _, c := range stats.Hourly {
		if c.Count > max {
			max = c.Count
		}
	}
	s.render(w, "dashboard", dashboardData{
		baseData:  s.base(r, sess, "dashboard", "Dashboard"),
		Stats:     stats,
		MaxHourly: max,
	})
}

/* ------------------------------------------------------------------ */
/* Admin internal scan                                                */
/* ------------------------------------------------------------------ */

type adminScanData struct {
	baseData
	TLSPorts       []int
	SSHPorts       []int
	TLSDefault     int
	SSHDefault     int
	SSHLiveEnabled bool
	ScanError      string
	ScanType       string
	Target         string
	Port           int
	Deep           bool
}

func firstPort(ports []int, fallback int) int {
	if len(ports) > 0 {
		return ports[0]
	}
	return fallback
}

func preferredPort(ports []int, preferred int) int {
	for _, p := range ports {
		if p == preferred {
			return preferred
		}
	}
	return firstPort(ports, preferred)
}

func (s *Server) adminScanPage(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	s.render(w, "scan", adminScanData{
		baseData:       s.base(r, sess, "scan", "New scan"),
		TLSPorts:       s.cfg.TLSPorts,
		SSHPorts:       s.cfg.SSHPorts,
		TLSDefault:     preferredPort(s.cfg.TLSPorts, 443),
		SSHDefault:     preferredPort(s.cfg.SSHPorts, 22),
		SSHLiveEnabled: s.cfg.SSHLiveEnabled,
		ScanType:       "tls",
		Port:           preferredPort(s.cfg.TLSPorts, 443),
	})
}

func (s *Server) adminScanSubmit(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	kind := strings.TrimSpace(r.FormValue("type"))
	target := strings.TrimSpace(r.FormValue("target"))
	defaultPort := preferredPort(s.cfg.TLSPorts, 443)
	if kind == "ssh-host" || kind == "ssh" {
		kind = "ssh-host"
		defaultPort = preferredPort(s.cfg.SSHPorts, 22)
	} else if kind != "tls" {
		kind = "tls"
	}
	port := atoiDefault(r.FormValue("port"), defaultPort)
	deep := kind == "tls" && r.FormValue("deep") != ""
	scanTarget, err := netguard.WithPort(target, port)
	if err != nil {
		s.renderAdminScanError(w, r, sess, kind, target, port, deep, err.Error())
		return
	}
	if kind == "ssh-host" && !s.cfg.SSHLiveEnabled {
		s.renderAdminScanError(w, r, sess, kind, target, port, deep, "live SSH host scanning is disabled")
		return
	}
	select {
	case s.scanSem <- struct{}{}:
		defer func() { <-s.scanSem }()
	default:
		s.renderAdminScanError(w, r, sess, kind, target, port, deep, "the scanner is busy; try again in a few seconds")
		return
	}

	start := time.Now()
	var (
		displayTarget string
		grade         string
		score         int
		summary       string
		findings      []model.Finding
		result        any
		duration      time.Duration
	)
	switch kind {
	case "tls":
		res, err := tlsscan.LiveWithOptions(r.Context(), s.tlsGuard, scanTarget, s.cfg.ScanTimeout, tlsscan.ScanOptions{Deep: deep})
		if err != nil {
			s.renderAdminScanError(w, r, sess, kind, target, port, deep, err.Error())
			return
		}
		displayTarget = res.Address
		grade, score, summary = res.Grade, res.Score, res.Summary
		findings, result, duration = res.Findings, res, time.Duration(res.DurationMS)*time.Millisecond
	case "ssh-host":
		res, err := sshscan.ScanHost(r.Context(), s.sshGuard, scanTarget, s.cfg.ScanTimeout)
		if err != nil {
			s.renderAdminScanError(w, r, sess, kind, target, port, deep, err.Error())
			return
		}
		displayTarget = res.Address
		grade, score, summary = res.Grade, res.Score, res.Summary
		findings, result, duration = res.Findings, res, time.Duration(res.DurationMS)*time.Millisecond
	}
	if displayTarget == "" {
		displayTarget = scanTarget
	}
	if duration == 0 {
		duration = time.Since(start)
	}
	findingsJSON, _ := json.Marshal(findings)
	resultJSON, _ := json.Marshal(result)
	sc := &model.Scan{
		ID:           id.New("scan_"),
		CreatedAt:    time.Now().UTC(),
		Kind:         kind,
		Target:       displayTarget,
		ClientIP:     peerIP(r).String(),
		ClientTag:    "admin",
		UserAgent:    "key-scanner admin console",
		Status:       "ok",
		Grade:        grade,
		Score:        score,
		Summary:      truncate(summary, 2000),
		FindingsJSON: string(findingsJSON),
		ResultJSON:   string(resultJSON),
		DurationMS:   duration.Milliseconds(),
	}
	if err := s.store.InsertScan(r.Context(), sc); err != nil {
		s.renderAdminScanError(w, r, sess, kind, target, port, deep, "could not store scan: "+err.Error())
		return
	}
	auditAction := kind + " " + displayTarget
	if deep {
		auditAction = "deep " + auditAction
	}
	s.audit(r, "admin_scan", auditAction)
	http.Redirect(w, r, "/scans/"+sc.ID, http.StatusSeeOther)
}

func (s *Server) renderAdminScanError(w http.ResponseWriter, r *http.Request, sess *store.AdminSession, kind, target string, port int, deep bool, message string) {
	s.render(w, "scan", adminScanData{
		baseData:       s.base(r, sess, "scan", "New scan"),
		TLSPorts:       s.cfg.TLSPorts,
		SSHPorts:       s.cfg.SSHPorts,
		TLSDefault:     preferredPort(s.cfg.TLSPorts, 443),
		SSHDefault:     preferredPort(s.cfg.SSHPorts, 22),
		SSHLiveEnabled: s.cfg.SSHLiveEnabled,
		ScanError:      message,
		ScanType:       kind,
		Target:         target,
		Port:           port,
		Deep:           deep,
	})
}

/* ------------------------------------------------------------------ */
/* Scans                                                              */
/* ------------------------------------------------------------------ */

type scansData struct {
	baseData
	Scans   []model.Scan
	Total   int
	Page    int
	Pages   int
	PrevURL string
	NextURL string
	Query   string
	Kind    string
	Grade   string
	Sort    string
}

func (s *Server) scansPage(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	q := r.URL.Query()
	page := atoiDefault(q.Get("page"), 1)
	if page < 1 {
		page = 1
	}
	f := store.ScanFilter{
		Kind:   q.Get("kind"),
		Grade:  q.Get("grade"),
		Query:  q.Get("q"),
		Sort:   q.Get("sort"),
		Limit:  40,
		Offset: (page - 1) * 40,
	}
	scans, total, err := s.store.ListScans(r.Context(), f)
	if err != nil {
		http.Error(w, "scan list unavailable", http.StatusInternalServerError)
		return
	}
	pages := (total + 39) / 40
	if pages < 1 {
		pages = 1
	}
	s.render(w, "scans", scansData{
		baseData: s.base(r, sess, "scans", "Scans"),
		Scans:    scans,
		Total:    total,
		Page:     page,
		Pages:    pages,
		PrevURL:  pageURL(r, page-1),
		NextURL:  pageURL(r, page+1),
		Query:    f.Query,
		Kind:     f.Kind,
		Grade:    f.Grade,
		Sort:     f.Sort,
	})
}

type scanDetailData struct {
	baseData
	Scan           model.Scan
	Findings       []model.Finding
	TLS            *tlsscan.Result
	Cert           *tlsscan.CertReport
	SSHHost        *sshscan.HostResult
	SSHKey         *sshscan.KeyInfo
	CSR            *certtool.CSRResult
	Convert        *certtool.ConvertResult
	RawJSON        string
	Tags           []string
	ClientReported bool
}

func (s *Server) scanDetail(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	scan, err := s.store.GetScan(r.Context(), r.PathValue("id"))
	if err != nil {
		if store.IsNotFound(err) {
			http.Redirect(w, r, "/scans?err=notfound", http.StatusSeeOther)
			return
		}
		http.Error(w, "scan unavailable", http.StatusInternalServerError)
		return
	}
	data := scanDetailData{
		baseData: s.base(r, sess, "scans", "Scan · "+scan.Target),
		Scan:     *scan,
		RawJSON:  prettyJSON(scan.ResultJSON),
	}
	_ = json.Unmarshal([]byte(scan.FindingsJSON), &data.Findings)
	if scan.Kind == "ssh-key" && strings.Contains(scan.ResultJSON, `"client_reported":true`) {
		data.ClientReported = true
	}
	switch scan.Kind {
	case "tls":
		var res tlsscan.Result
		if json.Unmarshal([]byte(scan.ResultJSON), &res) == nil {
			data.TLS = &res
		}
	case "tls-paste", "cert":
		var rep tlsscan.CertReport
		if json.Unmarshal([]byte(scan.ResultJSON), &rep) == nil {
			data.Cert = &rep
		}
	case "ssh-host":
		var res sshscan.HostResult
		if json.Unmarshal([]byte(scan.ResultJSON), &res) == nil {
			data.SSHHost = &res
		}
	case "ssh-key":
		var key sshscan.KeyInfo
		if json.Unmarshal([]byte(scan.ResultJSON), &key) == nil {
			data.SSHKey = &key
		}
	case "csr":
		var csr certtool.CSRResult
		if json.Unmarshal([]byte(scan.ResultJSON), &csr) == nil {
			data.CSR = &csr
		}
	case "convert":
		var cv certtool.ConvertResult
		if json.Unmarshal([]byte(scan.ResultJSON), &cv) == nil {
			data.Convert = &cv
		}
	}
	if scan.Tags != "" {
		for _, t := range strings.Split(scan.Tags, ",") {
			if t = strings.TrimSpace(t); t != "" {
				data.Tags = append(data.Tags, t)
			}
		}
	}
	s.render(w, "scan_detail", data)
}

func (s *Server) scansBulk(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	ids := selectedScanIDs(r)
	if len(ids) == 0 {
		http.Redirect(w, r, "/scans?err=invalid-input", http.StatusSeeOther)
		return
	}
	scans, err := s.store.GetScans(r.Context(), ids)
	if err != nil {
		http.Error(w, "scan selection unavailable", http.StatusInternalServerError)
		return
	}
	if len(scans) == 0 {
		http.Redirect(w, r, "/scans?err=notfound", http.StatusSeeOther)
		return
	}
	switch r.FormValue("action") {
	case "delete":
		deleted := 0
		for _, sc := range scans {
			if err := s.store.DeleteScan(r.Context(), sc.ID); err == nil {
				deleted++
			}
		}
		s.audit(r, "scan_bulk_delete", fmt.Sprintf("deleted %d selected scans", deleted))
		http.Redirect(w, r, "/scans?msg=deleted", http.StatusSeeOther)
	case "export":
		s.writeScanExport(w, scans)
	case "report":
		s.writeScanReport(w, scans)
	default:
		http.Redirect(w, r, "/scans?err=invalid-input", http.StatusSeeOther)
	}
}

func selectedScanIDs(r *http.Request) []string {
	seen := map[string]bool{}
	out := make([]string, 0, 40)
	for _, id := range r.Form["ids"] {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
		if len(out) >= 200 {
			break
		}
	}
	return out
}

type exportScan struct {
	ID         string          `json:"id"`
	CreatedAt  time.Time       `json:"created_at"`
	Kind       string          `json:"kind"`
	Target     string          `json:"target"`
	ClientIP   string          `json:"client_ip"`
	ClientTag  string          `json:"client_tag"`
	UserAgent  string          `json:"user_agent"`
	Status     string          `json:"status"`
	Grade      string          `json:"grade"`
	Score      int             `json:"score"`
	Summary    string          `json:"summary"`
	DurationMS int64           `json:"duration_ms"`
	Error      string          `json:"error"`
	Note       string          `json:"note"`
	Tags       string          `json:"tags"`
	Findings   json.RawMessage `json:"findings"`
	Result     json.RawMessage `json:"result"`
}

func (s *Server) writeScanExport(w http.ResponseWriter, scans []model.Scan) {
	out := make([]exportScan, 0, len(scans))
	for _, sc := range scans {
		out = append(out, exportScan{
			ID: sc.ID, CreatedAt: sc.CreatedAt, Kind: sc.Kind, Target: sc.Target,
			ClientIP: sc.ClientIP, ClientTag: sc.ClientTag, UserAgent: sc.UserAgent,
			Status: sc.Status, Grade: sc.Grade, Score: sc.Score, Summary: sc.Summary,
			DurationMS: sc.DurationMS, Error: sc.Error, Note: sc.Note, Tags: sc.Tags,
			Findings: rawJSON(sc.FindingsJSON), Result: rawJSON(sc.ResultJSON),
		})
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		http.Error(w, "export failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="key-scanner-scans-%s.json"`, time.Now().UTC().Format("20060102-150405")))
	_, _ = w.Write(buf.Bytes())
}

type reportScan struct {
	Scan           model.Scan
	Findings       []model.Finding
	ClientReported bool
	Deep           *tlsscan.DeepInfo
}

type scanReportData struct {
	Generated time.Time
	Version   string
	Scans     []reportScan
}

func (s *Server) writeScanReport(w http.ResponseWriter, scans []model.Scan) {
	data := scanReportData{Generated: time.Now().UTC(), Version: s.version}
	for _, sc := range scans {
		var findings []model.Finding
		_ = json.Unmarshal([]byte(sc.FindingsJSON), &findings)
		item := reportScan{
			Scan:           sc,
			Findings:       findings,
			ClientReported: sc.Kind == "ssh-key" && strings.Contains(sc.ResultJSON, `"client_reported":true`),
		}
		if sc.Kind == "tls" {
			var res tlsscan.Result
			if json.Unmarshal([]byte(sc.ResultJSON), &res) == nil {
				item.Deep = res.Deep
			}
		}
		data.Scans = append(data.Scans, item)
	}
	var buf bytes.Buffer
	if err := s.reportTmpl.ExecuteTemplate(&buf, "report", data); err != nil {
		s.log.Error("render scan report", "error", err)
		http.Error(w, "report failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="key-scanner-report-%s.html"`, time.Now().UTC().Format("20060102-150405")))
	_, _ = w.Write(buf.Bytes())
}

func rawJSON(value string) json.RawMessage {
	if !json.Valid([]byte(value)) {
		return json.RawMessage("null")
	}
	return json.RawMessage(value)
}

func (s *Server) scanMeta(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	id := r.PathValue("id")
	starred := r.FormValue("starred") == "on" || r.FormValue("starred") == "1"
	note := truncate(strings.TrimSpace(r.FormValue("note")), 4000)
	tags := truncate(strings.TrimSpace(r.FormValue("tags")), 300)
	if err := s.store.UpdateScanMeta(r.Context(), id, starred, note, tags); err != nil {
		http.Redirect(w, r, "/scans/"+url.PathEscape(id)+"?err=notfound", http.StatusSeeOther)
		return
	}
	s.audit(r, "scan_meta", "updated "+id)
	http.Redirect(w, r, "/scans/"+url.PathEscape(id)+"?msg=saved", http.StatusSeeOther)
}

func (s *Server) scanDelete(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	id := r.PathValue("id")
	if err := s.store.DeleteScan(r.Context(), id); err != nil {
		http.Redirect(w, r, "/scans?err=notfound", http.StatusSeeOther)
		return
	}
	s.audit(r, "scan_delete", "deleted "+id)
	http.Redirect(w, r, "/scans?msg=deleted", http.StatusSeeOther)
}

/* ------------------------------------------------------------------ */
/* Traffic                                                            */
/* ------------------------------------------------------------------ */

type trafficData struct {
	baseData
	Requests []model.Request
	Total    int
	Page     int
	Pages    int
	PrevURL  string
	NextURL  string
	Query    string
	Kind     string
	ClientIP string
	Blocked  bool
}

func (s *Server) trafficPage(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	q := r.URL.Query()
	page := atoiDefault(q.Get("page"), 1)
	if page < 1 {
		page = 1
	}
	f := store.RequestFilter{
		Kind:     q.Get("kind"),
		Query:    q.Get("q"),
		ClientIP: q.Get("ip"),
		Blocked:  q.Get("blocked") == "1",
		Limit:    50,
		Offset:   (page - 1) * 50,
	}
	reqs, total, err := s.store.ListRequests(r.Context(), f)
	if err != nil {
		http.Error(w, "traffic unavailable", http.StatusInternalServerError)
		return
	}
	pages := (total + 49) / 50
	if pages < 1 {
		pages = 1
	}
	s.render(w, "traffic", trafficData{
		baseData: s.base(r, sess, "traffic", "Traffic"),
		Requests: reqs,
		Total:    total,
		Page:     page,
		Pages:    pages,
		PrevURL:  pageURL(r, page-1),
		NextURL:  pageURL(r, page+1),
		Query:    f.Query,
		Kind:     f.Kind,
		ClientIP: f.ClientIP,
		Blocked:  f.Blocked,
	})
}

type headerRow struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Redacted bool   `json:"redacted"`
}

type trafficDetailData struct {
	baseData
	Request        model.Request
	Headers        []headerRow
	Browser        string
	TLS            string
	Scan           *model.Scan
	AlreadyBlocked bool
}

func (s *Server) trafficDetail(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	req, err := s.store.GetRequest(r.Context(), r.PathValue("id"))
	if err != nil {
		if store.IsNotFound(err) {
			http.Redirect(w, r, "/traffic?err=notfound", http.StatusSeeOther)
			return
		}
		http.Error(w, "request unavailable", http.StatusInternalServerError)
		return
	}
	data := trafficDetailData{
		baseData: s.base(r, sess, "traffic", "Traffic · "+req.Path),
		Request:  *req,
		Browser:  prettyJSON(req.BrowserJSON),
		TLS:      prettyJSON(req.TLSJSON),
	}
	_ = json.Unmarshal([]byte(req.HeadersJSON), &data.Headers)
	if req.ScanID != "" {
		if sc, err := s.store.GetScan(r.Context(), req.ScanID); err == nil {
			data.Scan = sc
		}
	}
	if ip, err := netip.ParseAddr(req.ClientIP); err == nil {
		blocked, _, _ := s.store.Blocked(r.Context(), ip)
		data.AlreadyBlocked = blocked
	}
	s.render(w, "traffic_detail", data)
}

func (s *Server) trafficDelete(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	id := r.PathValue("id")
	if err := s.store.DeleteRequest(r.Context(), id); err != nil {
		http.Redirect(w, r, "/traffic?err=notfound", http.StatusSeeOther)
		return
	}
	s.audit(r, "traffic_delete", "deleted "+id)
	http.Redirect(w, r, "/traffic?msg=deleted", http.StatusSeeOther)
}

func (s *Server) trafficBlock(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	req, err := s.store.GetRequest(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Redirect(w, r, "/traffic?err=notfound", http.StatusSeeOther)
		return
	}
	ip, err := netip.ParseAddr(req.ClientIP)
	if err != nil {
		http.Redirect(w, r, "/traffic/"+url.PathEscape(req.ID)+"?err=invalid-input", http.StatusSeeOther)
		return
	}
	if err := s.store.AddBlock(r.Context(), newBlockID(), ip.String(), "Blocked from request "+req.ID); err != nil {
		http.Redirect(w, r, "/traffic/"+url.PathEscape(req.ID)+"?err=invalid-input", http.StatusSeeOther)
		return
	}
	s.audit(r, "block_add", "blocked "+ip.String()+" from "+req.ID)
	http.Redirect(w, r, "/blocklist?msg=blocked", http.StatusSeeOther)
}

/* ------------------------------------------------------------------ */
/* Clients and blocklist                                              */
/* ------------------------------------------------------------------ */

type clientsData struct {
	baseData
	Clients []store.ClientProfile
	Query   string
}

func (s *Server) clientsPage(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	clients, err := s.store.ListClients(r.Context(), q, 150)
	if err != nil {
		http.Error(w, "clients unavailable", http.StatusInternalServerError)
		return
	}
	s.render(w, "clients", clientsData{
		baseData: s.base(r, sess, "clients", "Clients"),
		Clients:  clients,
		Query:    q,
	})
}

type blocklistData struct {
	baseData
	Blocks []model.Block
}

func (s *Server) blocklistPage(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	blocks, err := s.store.ListBlocks(r.Context())
	if err != nil {
		http.Error(w, "blocklist unavailable", http.StatusInternalServerError)
		return
	}
	s.render(w, "blocklist", blocklistData{
		baseData: s.base(r, sess, "blocklist", "Blocklist"),
		Blocks:   blocks,
	})
}

func (s *Server) blocklistAdd(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	prefixes, err := netguard.ParseCIDRList(r.FormValue("cidr"))
	if err != nil || len(prefixes) != 1 {
		http.Redirect(w, r, "/blocklist?err=invalid-input", http.StatusSeeOther)
		return
	}
	note := truncate(strings.TrimSpace(r.FormValue("note")), 500)
	if note == "" {
		note = "manual block"
	}
	if err := s.store.AddBlock(r.Context(), newBlockID(), prefixes[0].String(), note); err != nil {
		http.Redirect(w, r, "/blocklist?err=invalid-input", http.StatusSeeOther)
		return
	}
	s.audit(r, "block_add", "blocked "+prefixes[0].String()+": "+note)
	http.Redirect(w, r, "/blocklist?msg=blocked", http.StatusSeeOther)
}

func (s *Server) blocklistDelete(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	id := r.PathValue("id")
	if err := s.store.DeleteBlock(r.Context(), id); err != nil {
		http.Redirect(w, r, "/blocklist?err=notfound", http.StatusSeeOther)
		return
	}
	s.audit(r, "block_delete", "removed "+id)
	http.Redirect(w, r, "/blocklist?msg=unblocked", http.StatusSeeOther)
}

/* ------------------------------------------------------------------ */
/* Domain exclusions                                                  */
/* ------------------------------------------------------------------ */

type domainExclusionsData struct {
	baseData
	Exclusions []model.DomainExclusion
}

func (s *Server) domainExclusionsPage(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	exclusions, err := s.store.ListDomainExclusions(r.Context())
	if err != nil {
		http.Error(w, "domain exclusions unavailable", http.StatusInternalServerError)
		return
	}
	s.render(w, "exclusions", domainExclusionsData{
		baseData:   s.base(r, sess, "exclusions", "Domain exclusions"),
		Exclusions: exclusions,
	})
}

func (s *Server) domainExclusionAdd(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	pattern, err := domainfilter.NormalizePattern(r.FormValue("pattern"))
	if err != nil {
		http.Redirect(w, r, "/exclusions?err=invalid-input", http.StatusSeeOther)
		return
	}
	note := truncate(strings.TrimSpace(r.FormValue("note")), 500)
	if note == "" {
		note = "manual domain exclusion"
	}
	if err := s.store.AddDomainExclusion(r.Context(), id.New("dom_"), pattern, note); err != nil {
		http.Redirect(w, r, "/exclusions?err=invalid-input", http.StatusSeeOther)
		return
	}
	s.audit(r, "domain_exclusion_add", "excluded "+pattern+": "+note)
	http.Redirect(w, r, "/exclusions?msg=domain-added", http.StatusSeeOther)
}

func (s *Server) domainExclusionDelete(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	id := r.PathValue("id")
	if err := s.store.DeleteDomainExclusion(r.Context(), id); err != nil {
		http.Redirect(w, r, "/exclusions?err=notfound", http.StatusSeeOther)
		return
	}
	s.audit(r, "domain_exclusion_delete", "removed "+id)
	http.Redirect(w, r, "/exclusions?msg=domain-removed", http.StatusSeeOther)
}

/* ------------------------------------------------------------------ */
/* Security, audit, purge, metrics                                    */
/* ------------------------------------------------------------------ */

type securityData struct {
	baseData
	Passkeys      []model.Passkey
	RPIDs         []string
	Origins       []string
	SessionStart  time.Time
	SessionExpiry time.Time
	SessionIP     string
	SessionUA     string
	Secure        bool
}

func (s *Server) securityPage(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	passkeys, err := s.store.ListPasskeys(r.Context())
	if err != nil {
		http.Error(w, "passkeys unavailable", http.StatusInternalServerError)
		return
	}
	s.render(w, "security", securityData{
		baseData:      s.base(r, sess, "security", "Security"),
		Passkeys:      passkeys,
		RPIDs:         s.cfg.WebAuthnRPIDs,
		Origins:       s.cfg.WebAuthnOrigins,
		SessionStart:  sess.CreatedAt,
		SessionExpiry: sess.ExpiresAt,
		SessionIP:     sess.ClientIP,
		SessionUA:     sess.UserAgent,
		Secure:        s.secureRequest(r) || isLocalHost(r.Host),
	})
}

type auditData struct {
	baseData
	Audit []model.Audit
}

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	entries, err := s.store.ListAudit(r.Context(), 300)
	if err != nil {
		http.Error(w, "audit unavailable", http.StatusInternalServerError)
		return
	}
	s.render(w, "audit", auditData{
		baseData: s.base(r, sess, "audit", "Audit log"),
		Audit:    entries,
	})
}

type purgeData struct {
	baseData
	Storage int64
}

func (s *Server) purgePage(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	s.render(w, "purge", purgeData{
		baseData: s.base(r, sess, "purge", "Purge"),
		Storage:  s.store.DBBytes(r.Context()),
	})
}

func (s *Server) purgeSubmit(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	switch r.FormValue("mode") {
	case "all":
		if r.FormValue("confirm") != "PURGE" {
			http.Redirect(w, r, "/purge?err=invalid-input", http.StatusSeeOther)
			return
		}
		if err := s.store.DeleteAll(r.Context()); err != nil {
			http.Error(w, "purge failed", http.StatusInternalServerError)
			return
		}
		s.audit(r, "purge_all", "deleted all scans and traffic")
	case "older":
		days := atoiDefault(r.FormValue("days"), 30)
		if days < 1 || days > 3650 {
			http.Redirect(w, r, "/purge?err=invalid-input", http.StatusSeeOther)
			return
		}
		cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
		n1, err1 := s.store.DeleteRequestsBefore(r.Context(), cutoff)
		n2, err2 := s.store.DeleteScansBefore(r.Context(), cutoff)
		if err1 != nil || err2 != nil {
			http.Error(w, "purge failed", http.StatusInternalServerError)
			return
		}
		s.audit(r, "purge_older", fmt.Sprintf("older than %d days: %d requests, %d scans", days, n1, n2))
	case "size":
		targetMB := atoiDefault(r.FormValue("target_mb"), 512)
		if targetMB < 16 || targetMB > 102400 {
			http.Redirect(w, r, "/purge?err=invalid-input", http.StatusSeeOther)
			return
		}
		n, err := s.store.PurgeOldest(r.Context(), int64(targetMB)*1024*1024)
		if err != nil {
			http.Error(w, "purge failed", http.StatusInternalServerError)
			return
		}
		s.audit(r, "purge_size", fmt.Sprintf("target %d MiB, removed %d rows", targetMB, n))
	default:
		http.Redirect(w, r, "/purge?err=invalid-input", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/purge?msg=purged", http.StatusSeeOther)
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request, sess *store.AdminSession) {
	st, err := s.store.Stats(r.Context())
	if err != nil {
		http.Error(w, "metrics unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "# HELP key_scanner_scans_total Stored scans by kind.\n")
	fmt.Fprintf(w, "# TYPE key_scanner_scans_total gauge\n")
	fmt.Fprintf(w, "key_scanner_scans_total{kind=\"tls\"} %d\n", st.TLS24h)
	fmt.Fprintf(w, "key_scanner_scans_total{kind=\"ssh\"} %d\n", st.SSH24h)
	fmt.Fprintf(w, "key_scanner_scans_total{kind=\"cert\"} %d\n", st.Cert24h)
	fmt.Fprintf(w, "key_scanner_scans_total{kind=\"all\"} %d\n", st.TotalScans)
	fmt.Fprintf(w, "# TYPE key_scanner_requests_total gauge\n")
	fmt.Fprintf(w, "key_scanner_requests_total{window=\"24h\"} %d\n", st.Requests24h)
	fmt.Fprintf(w, "key_scanner_requests_total{window=\"all\"} %d\n", st.TotalReqs)
	fmt.Fprintf(w, "key_scanner_blocked_requests_24h %d\n", st.Blocked24h)
	fmt.Fprintf(w, "key_scanner_db_bytes %d\n", st.Storage)
	fmt.Fprintf(w, "key_scanner_passkeys %d\n", st.Passkeys)
	fmt.Fprintf(w, "key_scanner_uptime_seconds %.0f\n", time.Since(s.started).Seconds())
}

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */

func pageURL(r *http.Request, page int) string {
	q := r.URL.Query()
	if page < 1 {
		page = 1
	}
	q.Set("page", strconv.Itoa(page))
	return r.URL.Path + "?" + q.Encode()
}

func atoiDefault(v string, def int) int {
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func prettyJSON(s string) string {
	if strings.TrimSpace(s) == "" || s == "{}" {
		return "{}"
	}
	var out bytes.Buffer
	if err := json.Indent(&out, []byte(s), "", "  "); err != nil {
		return s
	}
	return out.String()
}

func newBlockID() string {
	return id.New("blk_")
}
