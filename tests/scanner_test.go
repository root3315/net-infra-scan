package main

import (
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestParsePortRange(t *testing.T) {
	tests := []struct {
		name      string
		portRange string
		want      []int
		wantErr   bool
	}{
		{
			name:      "single port",
			portRange: "80",
			want:      []int{80},
			wantErr:   false,
		},
		{
			name:      "multiple ports",
			portRange: "22,80,443",
			want:      []int{22, 80, 443},
			wantErr:   false,
		},
		{
			name:      "port range",
			portRange: "1-5",
			want:      []int{1, 2, 3, 4, 5},
			wantErr:   false,
		},
		{
			name:      "mixed format",
			portRange: "22,80-82,443",
			want:      []int{22, 80, 81, 82, 443},
			wantErr:   false,
		},
		{
			name:      "invalid range",
			portRange: "100-50",
			want:      nil,
			wantErr:   true,
		},
		{
			name:      "port out of range",
			portRange: "70000",
			want:      nil,
			wantErr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parsePortRange(tt.portRange)
			if (err != nil) != tt.wantErr {
				t.Errorf("parsePortRange() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr && !intSliceEqual(got, tt.want) {
				t.Errorf("parsePortRange() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseInt(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  int
	}{
		{"valid number", "123", 123},
		{"zero", "0", 0},
		{"single digit", "5", 5},
		{"invalid chars", "12a", -1},
		{"empty", "", 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseInt(tt.input)
			if got != tt.want {
				t.Errorf("parseInt(%q) = %d, want %d", tt.input, got, tt.want)
			}
		})
	}
}

func TestIsValidHost(t *testing.T) {
	tests := []struct {
		name string
		host string
		want bool
	}{
		{"valid ipv4", "127.0.0.1", true},
		{"valid ipv4 public", "8.8.8.8", true},
		{"invalid ipv4", "256.256.256.256", false},
		{"localhost", "localhost", true},
		{"google dns", "dns.google", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isValidHost(tt.host)
			if got != tt.want {
				t.Errorf("isValidHost(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}
}

func TestValidateConfig(t *testing.T) {
	tests := []struct {
		name    string
		config  *Config
		wantErr bool
	}{
		{
			name: "valid config",
			config: &Config{
				TargetHosts: []string{"127.0.0.1"},
				PortRange:   "1-100",
				Timeout:     time.Second,
				ScanType:    "tcp",
				Concurrency: 50,
			},
			wantErr: false,
		},
		{
			name: "concurrency too high",
			config: &Config{
				TargetHosts: []string{"127.0.0.1"},
				Concurrency: 1001,
			},
			wantErr: true,
		},
		{
			name: "invalid scan type",
			config: &Config{
				TargetHosts: []string{"127.0.0.1"},
				ScanType:    "invalid",
			},
			wantErr: true,
		},
		{
			name: "invalid output format",
			config: &Config{
				TargetHosts:  []string{"127.0.0.1"},
				OutputFormat: "xml",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateConfig(tt.config)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateConfig() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestGetCommonVulnerabilities(t *testing.T) {
	vulns := GetCommonVulnerabilities()

	if len(vulns) == 0 {
		t.Error("GetCommonVulnerabilities() returned empty map")
	}

	expectedPorts := []int{21, 22, 23, 25, 80, 443, 445, 3306, 3389, 5432, 6379, 27017}
	for _, port := range expectedPorts {
		if _, exists := vulns[port]; !exists {
			t.Errorf("GetCommonVulnerabilities() missing port %d", port)
		}
	}
}

func TestVulnerabilitySeverity(t *testing.T) {
	vulns := GetCommonVulnerabilities()

	hasCritical := false
	hasHigh := false
	hasMedium := false

	for _, portVulns := range vulns {
		for _, v := range portVulns {
			switch v.Severity {
			case SeverityCritical:
				hasCritical = true
			case SeverityHigh:
				hasHigh = true
			case SeverityMedium:
				hasMedium = true
			}
		}
	}

	if !hasCritical {
		t.Error("Expected at least one CRITICAL vulnerability")
	}
	if !hasHigh {
		t.Error("Expected at least one HIGH vulnerability")
	}
	if !hasMedium {
		t.Error("Expected at least one MEDIUM vulnerability")
	}
}

func TestCalculateRiskScore(t *testing.T) {
	tests := []struct {
		name     string
		summary  Summary
		wantMin  int
		wantMax  int
	}{
		{
			name: "no vulnerabilities",
			summary: Summary{
				CriticalVulns: 0,
				HighVulns:     0,
				MediumVulns:   0,
				LowVulns:      0,
			},
			wantMin: 0,
			wantMax: 10,
		},
		{
			name: "critical vulnerability",
			summary: Summary{
				CriticalVulns: 1,
			},
			wantMin: 10,
			wantMax: 20,
		},
		{
			name: "multiple high vulnerabilities",
			summary: Summary{
				HighVulns: 5,
			},
			wantMin: 40,
			wantMax: 50,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := calculateRiskScore(tt.summary)
			if got < tt.wantMin || got > tt.wantMax {
				t.Errorf("calculateRiskScore() = %d, want between %d and %d", got, tt.wantMin, tt.wantMax)
			}
		})
	}
}

func TestGetRiskLevel(t *testing.T) {
	tests := []struct {
		score int
		want  string
	}{
		{90, "CRITICAL"},
		{70, "HIGH"},
		{50, "MEDIUM"},
		{30, "LOW"},
		{10, "MINIMAL"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			got := getRiskLevel(tt.score)
			if got != tt.want {
				t.Errorf("getRiskLevel(%d) = %s, want %s", tt.score, got, tt.want)
			}
		})
	}
}

func TestGenerateReport(t *testing.T) {
	result := &ScanResult{
		Host: "127.0.0.1",
		OpenPorts: []PortInfo{
			{Port: 22, Protocol: "tcp", State: "open", Service: "ssh"},
			{Port: 80, Protocol: "tcp", State: "open", Service: "http"},
		},
		ClosedPorts:   100,
		FilteredPorts: 5,
		Vulnerabilities: []Vulnerability{
			{
				ID:       "NET-010",
				Host:     "127.0.0.1",
				Port:     22,
				Severity: SeverityMedium,
				Title:    "SSH Service Exposed",
			},
		},
		ScanTime: time.Now(),
		Duration: time.Second,
	}

	report := GenerateReport(result, "text")

	if report.ScanInfo.Tool != "net-infra-scan" {
		t.Errorf("Report tool = %s, want net-infra-scan", report.ScanInfo.Tool)
	}

	if report.Summary.OpenPorts != 2 {
		t.Errorf("Report open ports = %d, want 2", report.Summary.OpenPorts)
	}

	if report.Summary.TotalVulns != 1 {
		t.Errorf("Report total vulns = %d, want 1", report.Summary.TotalVulns)
	}

	if report.Summary.RiskLevel == "" {
		t.Error("Report risk level is empty")
	}
}

func TestReportJSONSerialization(t *testing.T) {
	report := &Report{
		ScanInfo: ScanInfo{
			Tool:     "net-infra-scan",
			Version:  Version,
			Duration: "1s",
		},
		Summary: Summary{
			TotalPorts:    100,
			OpenPorts:     5,
			RiskScore:     25,
			RiskLevel:     "LOW",
		},
		OpenPorts: []PortInfo{
			{Port: 22, Protocol: "tcp", Service: "ssh"},
		},
	}

	jsonStr, err := FormatReportJSON(report)
	if err != nil {
		t.Fatalf("FormatReportJSON() error = %v", err)
	}

	var decoded Report
	if err := json.Unmarshal([]byte(jsonStr), &decoded); err != nil {
		t.Fatalf("JSON unmarshal error = %v", err)
	}

	if decoded.ScanInfo.Tool != report.ScanInfo.Tool {
		t.Error("JSON round-trip failed for tool name")
	}
}

func TestSaveAndLoadReport(t *testing.T) {
	tmpFile := "/tmp/test_report_" + time.Now().Format("20060102150405") + ".json"
	defer os.Remove(tmpFile)

	report := &Report{
		ScanInfo: ScanInfo{
			Tool:    "net-infra-scan",
			Version: "1.0.0",
		},
		Summary: Summary{
			TotalPorts: 50,
			RiskScore:  30,
		},
	}

	if err := SaveReport(report, tmpFile); err != nil {
		t.Fatalf("SaveReport() error = %v", err)
	}

	loaded, err := LoadReport(tmpFile)
	if err != nil {
		t.Fatalf("LoadReport() error = %v", err)
	}

	if loaded.ScanInfo.Tool != report.ScanInfo.Tool {
		t.Error("Loaded report tool mismatch")
	}
}

func TestPortToString(t *testing.T) {
	tests := []struct {
		port int
		want string
	}{
		{22, "22"},
		{80, "80"},
		{65535, "65535"},
		{1, "1"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			got := PortToString(tt.port)
			if got != tt.want {
				t.Errorf("PortToString(%d) = %s, want %s", tt.port, got, tt.want)
			}
		})
	}
}

func TestFormatDuration(t *testing.T) {
	tests := []struct {
		duration time.Duration
		want     string
	}{
		{500 * time.Millisecond, "500ms"},
		{2500 * time.Millisecond, "2.50s"},
		{90 * time.Second, "1m30s"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			got := FormatDuration(tt.duration)
			if !strings.Contains(got, strings.TrimSuffix(tt.want, "0s")) && got != tt.want {
				t.Errorf("FormatDuration(%v) = %s, want %s", tt.duration, got, tt.want)
			}
		})
	}
}

func TestGetSeverityScore(t *testing.T) {
	tests := []struct {
		severity Severity
		want     int
	}{
		{SeverityCritical, 10},
		{SeverityHigh, 8},
		{SeverityMedium, 5},
		{SeverityLow, 2},
		{SeverityInfo, 0},
	}

	for _, tt := range tests {
		t.Run(string(tt.severity), func(t *testing.T) {
			got := GetSeverityScore(tt.severity)
			if got != tt.want {
				t.Errorf("GetSeverityScore(%s) = %d, want %d", tt.severity, got, tt.want)
			}
		})
	}
}

func TestScannerCreation(t *testing.T) {
	config := &Config{
		TargetHosts: []string{"127.0.0.1"},
		PortRange:   "1-100",
		Timeout:     time.Second,
		Concurrency: 10,
	}

	scanner := NewScanner(config)

	if scanner == nil {
		t.Fatal("NewScanner() returned nil")
	}

	if scanner.Config != config {
		t.Error("Scanner config not set correctly")
	}

	if scanner.Vulnerabilities == nil {
		t.Error("Scanner vulnerabilities map not initialized")
	}
}

func TestIdentifyService(t *testing.T) {
	scanner := &Scanner{
		Config: &Config{
			Timeout: time.Second,
		},
	}

	tests := []struct {
		port    int
		wantSvc string
	}{
		{21, "ftp"},
		{22, "ssh"},
		{80, "http"},
		{443, "https"},
		{3306, "mysql"},
		{9999, "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.wantSvc, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Skip("Cannot create test listener")
			}
			defer listener.Close()

			conn, err := net.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Skip("Cannot connect to test listener")
			}
			defer conn.Close()

			service := scanner.identifyService(tt.port, conn)
			if service != tt.wantSvc {
				t.Errorf("identifyService(%d) = %s, want %s", tt.port, service, tt.wantSvc)
			}
		})
	}
}

func intSliceEqual(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
