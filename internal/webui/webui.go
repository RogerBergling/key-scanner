// Package webui embeds the public and admin templates and static assets.
package webui

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"time"
)

//go:embed templates/*.html static/*
var content embed.FS

// Version is injected by main at startup.
var Version = "dev"

// AssetVersion busts browser caches when the binary changes.
var AssetVersion = "dev"

// StaticVersion is a short content hash of the embedded static assets. It keeps
// cache busting effective even when the binary was built without version or
// commit ldflags (for example, a local `go build`).
func StaticVersion() string {
	sub, err := Static()
	if err != nil {
		return "dev"
	}
	h := sha256.New()
	_ = fs.WalkDir(sub, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		data, readErr := fs.ReadFile(sub, path)
		if readErr != nil {
			return nil
		}
		_, _ = h.Write([]byte(path))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(data)
		return nil
	})
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// Funcs are shared by all templates.
var Funcs = template.FuncMap{
	"fmtTime": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.UTC().Format("2006-01-02 15:04:05 UTC")
	},
	"fmtTimeShort": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.UTC().Format("01-02 15:04")
	},
	"shortCipher": func(name string) string {
		name = strings.TrimPrefix(name, "TLS_")
		return strings.Replace(name, "_WITH_", "_", 1)
	},
	"cn": func(dn string) string {
		for _, part := range strings.Split(dn, ",") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(part, "CN=") {
				return strings.TrimPrefix(part, "CN=")
			}
		}
		return dn
	},
	"humanBytes": humanBytes,
	"durationMS": func(ms int64) string {
		if ms < 1000 {
			return fmt.Sprintf("%d ms", ms)
		}
		return fmt.Sprintf("%.2f s", float64(ms)/1000)
	},
	"gradeClass": func(g string) string {
		switch strings.ToUpper(g) {
		case "A+", "A":
			return "grade-a"
		case "B":
			return "grade-b"
		case "C":
			return "grade-c"
		case "D":
			return "grade-d"
		case "E":
			return "grade-e"
		default:
			return "grade-f"
		}
	},
	"severityClass": func(s string) string {
		switch s {
		case "critical", "high":
			return "sev-" + s
		case "medium":
			return "sev-medium"
		case "low":
			return "sev-low"
		default:
			return "sev-info"
		}
	},
	"kindLabel": func(k string) string {
		switch k {
		case "tls":
			return "TLS live"
		case "tls-paste":
			return "TLS pasted"
		case "ssh-host":
			return "SSH host"
		case "ssh-key":
			return "SSH key"
		case "cert":
			return "Certificate"
		case "csr":
			return "CSR"
		case "convert":
			return "Convert"
		default:
			return k
		}
	},
	"jsonPretty": func(s string) string {
		var out bytes.Buffer
		if err := json.Indent(&out, []byte(s), "", "  "); err != nil {
			return s
		}
		return out.String()
	},
	"short": func(s string, n int) string {
		if len(s) <= n {
			return s
		}
		return s[:n] + "…"
	},
	"join":      strings.Join,
	"hasPrefix": func(s, prefix string) bool { return strings.HasPrefix(s, prefix) },
	"dict": func(values ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i+1 < len(values); i += 2 {
			key, _ := values[i].(string)
			m[key] = values[i+1]
		}
		return m
	},
	"add": func(a, b int) int { return a + b },
	"sub": func(a, b int) int { return a - b },
	"mul": func(a, b int) int { return a * b },
	"div": func(a, b int) int {
		if b == 0 {
			return 0
		}
		return a / b
	},
	"pct": func(v, max int64) int {
		if max <= 0 {
			return 0
		}
		p := int(v * 100 / max)
		if p > 100 {
			return 100
		}
		return p
	},
	"yesno": func(v bool) string {
		if v {
			return "yes"
		}
		return "no"
	},
	"derefBool": func(v *bool) string {
		if v == nil {
			return "n/a"
		}
		if *v {
			return "yes"
		}
		return "no"
	},
	"urlquery": func(s string) string { return template.URLQueryEscaper(s) },
	"grades":   func() []string { return []string{"A+", "A", "B", "C", "D", "E", "F"} },
	"asset": func(name string) string {
		return "/static/" + name + "?v=" + url.QueryEscape(AssetVersion)
	},
	"inc": func(i int) int { return i + 1 },
	"dec": func(i int) int { return i - 1 },
}

// PublicIndex is the parsed public page.
func PublicIndex() (*template.Template, error) {
	return template.New("index.html").Funcs(Funcs).ParseFS(content, "templates/public_index.html")
}

// ReportTemplate parses the standalone selected-scan report.
func ReportTemplate() (*template.Template, error) {
	return template.New("report").Funcs(Funcs).ParseFS(content, "templates/admin_scan_report.html")
}

// LoginTemplate parses the admin login page.
func LoginTemplate() (*template.Template, error) {
	return template.New("login.html").Funcs(Funcs).ParseFS(content, "templates/admin_login.html")
}

// AdminTemplates parses the layout, partials, and each admin page into a set
// keyed by page name.
func AdminTemplates() (map[string]*template.Template, error) {
	pages := []string{
		"dashboard", "scan", "scans", "scan_detail", "traffic", "traffic_detail", "clients",
		"blocklist", "exclusions", "security", "audit", "purge", "error",
	}
	out := map[string]*template.Template{}
	for _, page := range pages {
		t, err := template.New("layout").Funcs(Funcs).ParseFS(content,
			"templates/admin_layout.html",
			"templates/admin_partials.html",
			"templates/admin_"+page+".html",
		)
		if err != nil {
			return nil, fmt.Errorf("parse admin template %s: %w", page, err)
		}
		out[page] = t
	}
	return out, nil
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	units := [...]string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	div, exp := int64(unit), 0
	for n2 := n / unit; n2 >= unit && exp < len(units)-1; n2 /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %s", float64(n)/float64(div), units[exp])
}

// Static returns the embedded static file system.
func Static() (fs.FS, error) { return fs.Sub(content, "static") }

// StaticHandler serves embedded assets with a long cache lifetime.
func StaticHandler() http.Handler {
	sub, _ := Static()
	h := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		h.ServeHTTP(w, r)
	})
}
