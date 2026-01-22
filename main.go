package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"
)

const (
	Version       = "1.0.0"
	DefaultTimeout = 2 * time.Second
	MinPort       = 1
	MaxPort       = 65535
)

type Config struct {
	TargetHosts    []string
	PortRange      string
	Timeout        time.Duration
	ScanType       string
	OutputFormat   string
	OutputFile     string
	Verbose        bool
	ShowHelp       bool
	ShowVersion    bool
	Concurrency    int
	SkipDiscovery  bool
}

func main() {
	config := parseFlags()

	if config.ShowHelp {
		printUsage()
		os.Exit(0)
	}

	if config.ShowVersion {
		printVersion()
		os.Exit(0)
	}

	if len(config.TargetHosts) == 0 {
		fmt.Fprintf(os.Stderr, "Error: no target hosts specified\n")
		printUsage()
		os.Exit(1)
	}

	if err := validateConfig(config); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	if config.Verbose {
		fmt.Printf("[*] Starting net-infra-scan v%s\n", Version)
		fmt.Printf("[*] Targets: %s\n", strings.Join(config.TargetHosts, ", "))
		fmt.Printf("[*] Port range: %s\n", config.PortRange)
		fmt.Printf("[*] Timeout: %v\n", config.Timeout)
		fmt.Printf("[*] Concurrency: %d\n", config.Concurrency)
		fmt.Println()
	}

	scanner := NewScanner(config)

	fmt.Println("[*] Initializing vulnerability database...")
	if err := scanner.LoadVulnerabilities(); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: failed to load vulnerabilities: %v\n", err)
	}

	fmt.Println("[*] Starting network scan...")
	startTime := time.Now()

	results, err := scanner.Scan()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error during scan: %v\n", err)
		os.Exit(1)
	}

	elapsed := time.Since(startTime)

	fmt.Printf("[*] Scan completed in %v\n", elapsed)
	fmt.Println()

	report := GenerateReport(results, config.OutputFormat)

	if config.OutputFile != "" {
		if err := SaveReport(report, config.OutputFile); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving report: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[*] Report saved to: %s\n", config.OutputFile)
	} else {
		PrintReport(report)
	}

	if len(results.Vulnerabilities) > 0 {
		os.Exit(2)
	}
}

func parseFlags() *Config {
	config := &Config{}

	flag.StringVar(&config.PortRange, "p", "1-1024", "Port range to scan (e.g., 1-1024, 80,443,8080)")
	flag.DurationVar(&config.Timeout, "t", DefaultTimeout, "Connection timeout per port")
	flag.StringVar(&config.ScanType, "s", "tcp", "Scan type: tcp, syn")
	flag.StringVar(&config.OutputFormat, "o", "text", "Output format: text, json")
	flag.StringVar(&config.OutputFile, "f", "", "Output file path")
	flag.BoolVar(&config.Verbose, "v", false, "Verbose output")
	flag.BoolVar(&config.ShowHelp, "h", false, "Show help")
	flag.BoolVar(&config.ShowVersion, "version", false, "Show version")
	flag.IntVar(&config.Concurrency, "c", 100, "Number of concurrent connections")
	flag.BoolVar(&config.SkipDiscovery, "Pn", false, "Skip host discovery")

	flag.Usage = func() {
		printUsage()
	}

	flag.Parse()

	config.TargetHosts = flag.Args()

	return config
}

func validateConfig(config *Config) error {
	if config.Concurrency < 1 || config.Concurrency > 1000 {
		return fmt.Errorf("concurrency must be between 1 and 1000")
	}

	if config.Timeout < 100*time.Millisecond || config.Timeout > 30*time.Second {
		return fmt.Errorf("timeout must be between 100ms and 30s")
	}

	validScanTypes := map[string]bool{"tcp": true, "syn": true}
	if !validScanTypes[config.ScanType] {
		return fmt.Errorf("invalid scan type: %s (use tcp or syn)", config.ScanType)
	}

	validFormats := map[string]bool{"text": true, "json": true}
	if !validFormats[config.OutputFormat] {
		return fmt.Errorf("invalid output format: %s (use text or json)", config.OutputFormat)
	}

	for _, host := range config.TargetHosts {
		if !isValidHost(host) {
			return fmt.Errorf("invalid host: %s", host)
		}
	}

	return nil
}

func isValidHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}

	ips, err := net.LookupHost(host)
	if err != nil {
		return false
	}

	return len(ips) > 0
}

func parsePortRange(portRange string) ([]int, error) {
	var ports []int

	parts := strings.Split(portRange, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "-") {
			rangeParts := strings.Split(part, "-")
			if len(rangeParts) != 2 {
				return nil, fmt.Errorf("invalid port range: %s", part)
			}

			start := parseInt(rangeParts[0])
			end := parseInt(rangeParts[1])

			if start < MinPort || end > MaxPort || start > end {
				return nil, fmt.Errorf("invalid port range: %s", part)
			}

			for p := start; p <= end; p++ {
				ports = append(ports, p)
			}
		} else {
			port := parseInt(part)
			if port < MinPort || port > MaxPort {
				return nil, fmt.Errorf("invalid port: %s", part)
			}
			ports = append(ports, port)
		}
	}

	return ports, nil
}

func parseInt(s string) int {
	var result int
	for _, c := range s {
		if c < '0' || c > '9' {
			return -1
		}
		result = result*10 + int(c-'0')
	}
	return result
}

func printUsage() {
	fmt.Printf(`net-infra-scan - Network Infrastructure Security Scanner

Usage:
  net-infra-scan [options] <target1> [target2] ...

Options:
  -p, --ports string    Port range to scan (default: "1-1024")
                        Examples: "1-1024", "80,443,8080", "22,80,443,8000-9000"
  -t, --timeout duration Connection timeout per port (default: 2s)
  -s, --scan-type string Scan type: tcp, syn (default: tcp)
  -o, --output string   Output format: text, json (default: text)
  -f, --file string     Output file path
  -c, --concurrency int Number of concurrent connections (default: 100)
  -Pn                   Skip host discovery (treat all hosts as online)
  -v, --verbose         Verbose output
  -h, --help            Show this help message
  --version             Show version

Examples:
  net-infra-scan 192.168.1.1
  net-infra-scan -p 22,80,443 example.com
  net-infra-scan -p 1-65535 -c 200 10.0.0.0/24
  net-infra-scan -o json -f report.json target.host

Notes:
  - Targets can be IP addresses, hostnames, or CIDR ranges
  - SYN scanning requires root/administrator privileges
  - Large port ranges and high concurrency may trigger security alerts
`)
}

func printVersion() {
	fmt.Printf("net-infra-scan version %s\n", Version)
	fmt.Printf("Go version: %s\n", runtime.Version())
	fmt.Printf("OS/Arch: %s/%s\n", runtime.GOOS, runtime.GOARCH)
}
