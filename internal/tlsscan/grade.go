package tlsscan

import (
	"fmt"
	"sort"
	"strings"

	"github.com/RogerBergling/key-scanner/internal/model"
)

func finding(id, group, title, severity, status, detail, fix string) model.Finding {
	return model.Finding{ID: id, Group: group, Title: title, Severity: severity, Status: status, Detail: detail, Fix: fix}
}

// Grade converts findings into a score, letter grade, and short summary.
// trusted and hostnameOK are hard requirements for a passing grade.
func Grade(findings []model.Finding, trusted, hostnameOK bool) (string, int, string) {
	score := 100
	hasWarn := false
	caps := map[string]bool{}

	for _, f := range findings {
		switch f.Status {
		case "fail":
			switch f.Severity {
			case "critical":
				score -= 30
			case "high":
				score -= 18
			case "medium":
				score -= 10
			case "low":
				score -= 4
			}
		case "warn":
			hasWarn = true
			switch f.Severity {
			case "critical":
				score -= 15
			case "high":
				score -= 9
			case "medium":
				score -= 5
			case "low":
				score -= 2
			}
		}
		if f.Status == "fail" || f.Status == "warn" {
			switch f.ID {
			case "cert.expired", "chain.expired.0", "cert.key.weak", "cert.signature", "chain.trusted", "csr.key.weak", "csr.signature", "csr.sigalg":
				caps["F"] = true
			case "tls.old":
				caps["B"] = true
			case "tls.weak_cipher", "cipher.weak":
				caps["C"] = true
			case "tls.no13":
				caps["A"] = true
			}
		}
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	grade := "F"
	switch {
	case score >= 90:
		grade = "A"
	case score >= 80:
		grade = "B"
	case score >= 70:
		grade = "C"
	case score >= 60:
		grade = "D"
	case score >= 50:
		grade = "E"
	}
	if score >= 97 && !hasWarn {
		grade = "A+"
	}
	if caps["A"] && grade == "A+" {
		grade = "A"
	}
	if caps["B"] && rank(grade) > rank("B") {
		grade = "B"
	}
	if caps["C"] && rank(grade) > rank("C") {
		grade = "C"
	}
	if caps["F"] || !trusted || !hostnameOK {
		grade = "F"
		score = min(score, 45)
	}

	return grade, score, summarize(findings, grade)
}

func summarize(findings []model.Finding, grade string) string {
	if grade == "A+" {
		return "Excellent: trusted future-proof chain, TLS 1.3, and a hardened HTTPS policy."
	}
	if grade == "A" {
		return "Strong: trusted chain and modern TLS. Review the remaining informational items."
	}
	var issues []string
	ranked := append([]model.Finding(nil), findings...)
	sort.SliceStable(ranked, func(i, j int) bool {
		return severityRank(ranked[i].Severity) > severityRank(ranked[j].Severity)
	})
	for _, f := range ranked {
		if (f.Status == "fail" || f.Status == "warn") && len(issues) < 3 {
			issues = append(issues, f.Title)
		}
	}
	if len(issues) == 0 {
		return "Scan completed."
	}
	return strings.Join(issues, "; ") + "."
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 1
	}
}

func rank(grade string) int {
	switch grade {
	case "A+":
		return 6
	case "A":
		return 5
	case "B":
		return 4
	case "C":
		return 3
	case "D":
		return 2
	case "E":
		return 1
	default:
		return 0
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// FindingCounts summarizes findings for compact admin rendering.
func FindingCounts(findings []model.Finding) string {
	var critical, high, medium, low int
	for _, f := range findings {
		if f.Status != "fail" && f.Status != "warn" {
			continue
		}
		switch f.Severity {
		case "critical":
			critical++
		case "high":
			high++
		case "medium":
			medium++
		case "low":
			low++
		}
	}
	return fmt.Sprintf("%d critical / %d high / %d medium / %d low", critical, high, medium, low)
}
