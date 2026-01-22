package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

type Report struct {
	ScanInfo       ScanInfo       `json:"scan_info"`
	Summary        Summary        `json:"summary"`
	OpenPorts      []PortInfo     `json:"open_ports"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
}

type ScanInfo struct {
	Tool       string    `json:"tool"`
	Version    string    `json:"version"`
	StartTime  time.Time `json:"start_time"`
	EndTime    time.Time `json:"end_time"`
	Duration   string    `json:"duration"`
	Targets    []string  `json:"targets"`
	PortRange  string    `json:"port_range"`
}

type Summary struct {
	TotalPorts       int `json:"total_ports"`
	OpenPorts        int `json:"open_ports"`
	ClosedPorts      int `json:"closed_ports"`
	FilteredPorts    int `json:"filtered_ports"`
	TotalVulns       int `json:"total_vulnerabilities"`
	CriticalVulns    int `json:"critical"`
	HighVulns        int `json:"high"`
	MediumVulns      int `json:"medium"`
	LowVulns         int `json:"low"`
	InfoVulns        int `json:"info"`
	RiskScore        int `json:"risk_score"`
	RiskLevel        string `json:"risk_level"`
}

func GenerateReport(result *ScanResult, format string) *Report {
	now := time.Now()
	
	report := &Report{
		ScanInfo: ScanInfo{
			Tool:      "net-infra-scan",
			Version:   Version,
			StartTime: result.ScanTime,
			EndTime:   now,
			Duration:  FormatDuration(result.Duration),
		},
		OpenPorts:      result.OpenPorts,
		Vulnerabilities: result.Vulnerabilities,
	}

	totalPorts := len(result.OpenPorts) + result.ClosedPorts + result.FilteredPorts
	
	report.Summary = Summary{
		TotalPorts:    totalPorts,
		OpenPorts:     len(result.OpenPorts),
		ClosedPorts:   result.ClosedPorts,
		FilteredPorts: result.FilteredPorts,
		TotalVulns:    len(result.Vulnerabilities),
	}

	for _, vuln := range result.Vulnerabilities {
		switch vuln.Severity {
		case SeverityCritical:
			report.Summary.CriticalVulns++
		case SeverityHigh:
			report.Summary.HighVulns++
		case SeverityMedium:
			report.Summary.MediumVulns++
		case SeverityLow:
			report.Summary.LowVulns++
		case SeverityInfo:
			report.Summary.InfoVulns++
		}
	}

	report.Summary.RiskScore = calculateRiskScore(report.Summary)
	report.Summary.RiskLevel = getRiskLevel(report.Summary.RiskScore)

	return report
}

func calculateRiskScore(summary Summary) int {
	score := 0
	score += summary.CriticalVulns * 10
	score += summary.HighVulns * 8
	score += summary.MediumVulns * 5
	score += summary.LowVulns * 2
	score += summary.InfoVulns * 0

	if summary.OpenPorts > 50 {
		score += 10
	} else if summary.OpenPorts > 20 {
		score += 5
	}

	if score > 100 {
		score = 100
	}

	return score
}

func getRiskLevel(score int) string {
	switch {
	case score >= 80:
		return "CRITICAL"
	case score >= 60:
		return "HIGH"
	case score >= 40:
		return "MEDIUM"
	case score >= 20:
		return "LOW"
	default:
		return "MINIMAL"
	}
}

func PrintReport(report *Report) {
	printHeader(report)
	printSummary(report)
	printOpenPorts(report)
	printVulnerabilities(report)
	printFooter(report)
}

func printHeader(report *Report) {
	fmt.Println(strings.Repeat("=", 70))
	fmt.Println("           NETWORK INFRASTRUCTURE SECURITY SCAN REPORT")
	fmt.Println(strings.Repeat("=", 70))
	fmt.Println()
	fmt.Printf("Tool:     %s v%s\n", report.ScanInfo.Tool, report.ScanInfo.Version)
	fmt.Printf("Started:  %s\n", report.ScanInfo.StartTime.Format("2006-01-02 15:04:05"))
	fmt.Printf("Completed: %s\n", report.ScanInfo.EndTime.Format("2006-01-02 15:04:05"))
	fmt.Printf("Duration: %s\n", report.ScanInfo.Duration)
	fmt.Println()
}

func printSummary(report *Report) {
	fmt.Println(strings.Repeat("-", 70))
	fmt.Println("SCAN SUMMARY")
	fmt.Println(strings.Repeat("-", 70))
	fmt.Printf("  Total Ports Scanned:    %d\n", report.Summary.TotalPorts)
	fmt.Printf("  Open Ports:             %d\n", report.Summary.OpenPorts)
	fmt.Printf("  Closed Ports:           %d\n", report.Summary.ClosedPorts)
	fmt.Printf("  Filtered Ports:         %d\n", report.Summary.FilteredPorts)
	fmt.Println()
	fmt.Printf("  Total Vulnerabilities:  %d\n", report.Summary.TotalVulns)
	if report.Summary.CriticalVulns > 0 {
		fmt.Printf("    [CRITICAL] %d\n", report.Summary.CriticalVulns)
	}
	if report.Summary.HighVulns > 0 {
		fmt.Printf("    [HIGH]     %d\n", report.Summary.HighVulns)
	}
	if report.Summary.MediumVulns > 0 {
		fmt.Printf("    [MEDIUM]   %d\n", report.Summary.MediumVulns)
	}
	if report.Summary.LowVulns > 0 {
		fmt.Printf("    [LOW]      %d\n", report.Summary.LowVulns)
	}
	if report.Summary.InfoVulns > 0 {
		fmt.Printf("    [INFO]     %d\n", report.Summary.InfoVulns)
	}
	fmt.Println()
	fmt.Printf("  Risk Score:             %d/100\n", report.Summary.RiskScore)
	fmt.Printf("  Risk Level:             %s\n", report.Summary.RiskLevel)
	fmt.Println()
}

func printOpenPorts(report *Report) {
	if len(report.OpenPorts) == 0 {
		return
	}

	fmt.Println(strings.Repeat("-", 70))
	fmt.Println("OPEN PORTS")
	fmt.Println(strings.Repeat("-", 70))
	fmt.Printf("%-8s %-12s %-15s %-20s\n", "PORT", "PROTOCOL", "SERVICE", "BANNER")
	fmt.Println(strings.Repeat("-", 70))

	for _, port := range report.OpenPorts {
		banner := port.Banner
		if len(banner) > 40 {
			banner = banner[:37] + "..."
		}
		if banner == "" {
			banner = "-"
		}
		fmt.Printf("%-8d %-12s %-15s %-20s\n", 
			port.Port, port.Protocol, port.Service, banner)
	}
	fmt.Println()
}

func printVulnerabilities(report *Report) {
	if len(report.Vulnerabilities) == 0 {
		return
	}

	fmt.Println(strings.Repeat("-", 70))
	fmt.Println("VULNERABILITIES")
	fmt.Println(strings.Repeat("-", 70))

	sort.Slice(report.Vulnerabilities, func(i, j int) bool {
		return GetSeverityScore(report.Vulnerabilities[i].Severity) > 
		       GetSeverityScore(report.Vulnerabilities[j].Severity)
	})

	for i, vuln := range report.Vulnerabilities {
		fmt.Printf("\n[%d] %s - %s\n", i+1, vuln.ID, vuln.Title)
		fmt.Printf("    Severity:    %s\n", vuln.Severity)
		fmt.Printf("    Host:        %s:%d (%s)\n", vuln.Host, vuln.Port, vuln.Service)
		if vuln.CVE != "" && vuln.CVE != "N/A" {
			fmt.Printf("    CVE:         %s (CVSS: %.1f)\n", vuln.CVE, vuln.CVSS)
		}
		fmt.Printf("    Description: %s\n", vuln.Description)
		fmt.Printf("    Remediation: %s\n", vuln.Remediation)
		if len(vuln.References) > 0 {
			fmt.Printf("    References:\n")
			for _, ref := range vuln.References {
				fmt.Printf("      - %s\n", ref)
			}
		}
	}
	fmt.Println()
}

func printFooter(report *Report) {
	fmt.Println(strings.Repeat("=", 70))
	if report.Summary.RiskScore >= 60 {
		fmt.Println("WARNING: Significant security issues detected. Immediate action recommended.")
	} else if report.Summary.RiskScore >= 40 {
		fmt.Println("NOTICE: Some security concerns found. Review and address as needed.")
	} else {
		fmt.Println("INFO: No critical security issues detected. Continue regular monitoring.")
	}
	fmt.Println(strings.Repeat("=", 70))
}

func SaveReport(report *Report, filename string) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal report: %w", err)
	}

	if err := os.WriteFile(filename, data, 0644); err != nil {
		return fmt.Errorf("failed to write report file: %w", err)
	}

	return nil
}

func LoadReport(filename string) (*Report, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to read report file: %w", err)
	}

	var report Report
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("failed to unmarshal report: %w", err)
	}

	return &report, nil
}

func FormatReportJSON(report *Report) (string, error) {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func CompareReports(old, new *Report) ReportComparison {
	comparison := ReportComparison{
		OldReport: old,
		NewReport: new,
	}

	oldVulnSet := make(map[string]bool)
	newVulnSet := make(map[string]bool)

	for _, v := range old.Vulnerabilities {
		key := fmt.Sprintf("%s:%d:%s", v.Host, v.Port, v.ID)
		oldVulnSet[key] = true
	}

	for _, v := range new.Vulnerabilities {
		key := fmt.Sprintf("%s:%d:%s", v.Host, v.Port, v.ID)
		newVulnSet[key] = true
	}

	for key := range newVulnSet {
		if !oldVulnSet[key] {
			comparison.NewVulnerabilities = append(comparison.NewVulnerabilities, key)
		}
	}

	for key := range oldVulnSet {
		if !newVulnSet[key] {
			comparison.ResolvedVulnerabilities = append(comparison.ResolvedVulnerabilities, key)
		}
	}

	comparison.RiskScoreChange = new.Summary.RiskScore - old.Summary.RiskScore

	return comparison
}

type ReportComparison struct {
	OldReport              *Report
	NewReport              *Report
	NewVulnerabilities     []string
	ResolvedVulnerabilities []string
	RiskScoreChange        int
}

func (c *ReportComparison) Summary() string {
	var sb strings.Builder

	sb.WriteString("Report Comparison Summary\n")
	sb.WriteString("=========================\n\n")

	if len(c.NewVulnerabilities) > 0 {
		sb.WriteString(fmt.Sprintf("New Vulnerabilities: %d\n", len(c.NewVulnerabilities)))
		for _, v := range c.NewVulnerabilities {
			sb.WriteString(fmt.Sprintf("  + %s\n", v))
		}
		sb.WriteString("\n")
	}

	if len(c.ResolvedVulnerabilities) > 0 {
		sb.WriteString(fmt.Sprintf("Resolved Vulnerabilities: %d\n", len(c.ResolvedVulnerabilities)))
		for _, v := range c.ResolvedVulnerabilities {
			sb.WriteString(fmt.Sprintf("  - %s\n", v))
		}
		sb.WriteString("\n")
	}

	if c.RiskScoreChange > 0 {
		sb.WriteString(fmt.Sprintf("Risk Score: INCREASED by %d\n", c.RiskScoreChange))
	} else if c.RiskScoreChange < 0 {
		sb.WriteString(fmt.Sprintf("Risk Score: DECREASED by %d\n", -c.RiskScoreChange))
	} else {
		sb.WriteString("Risk Score: UNCHANGED\n")
	}

	return sb.String()
}
