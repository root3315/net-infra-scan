package main

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ScanResult struct {
	Host            string
	OpenPorts       []PortInfo
	ClosedPorts     int
	FilteredPorts   int
	Vulnerabilities []Vulnerability
	ScanTime        time.Time
	Duration        time.Duration
}

type PortInfo struct {
	Port      int
	Protocol  string
	State     string
	Service   string
	Banner    string
}

type Scanner struct {
	Config          *Config
	Ports           []int
	Vulnerabilities map[int][]Vulnerability
	openPorts       map[int]bool
	mu              sync.Mutex
}

func NewScanner(config *Config) *Scanner {
	return &Scanner{
		Config:          config,
		Vulnerabilities: make(map[int][]Vulnerability),
		openPorts:       make(map[int]bool),
	}
}

func (s *Scanner) LoadVulnerabilities() error {
	commonVulns := GetCommonVulnerabilities()

	for port, vulns := range commonVulns {
		s.Vulnerabilities[port] = vulns
	}

	return nil
}

func (s *Scanner) Scan() (*ScanResult, error) {
	startTime := time.Now()

	ports, err := parsePortRange(s.Config.PortRange)
	if err != nil {
		return nil, fmt.Errorf("failed to parse port range: %w", err)
	}
	s.Ports = ports

	result := &ScanResult{
		ScanTime: startTime,
	}

	for _, target := range s.Config.TargetHosts {
		hosts, err := s.resolveTarget(target)
		if err != nil {
			if s.Config.Verbose {
				fmt.Printf("[!] Failed to resolve %s: %v\n", target, err)
			}
			continue
		}

		for _, host := range hosts {
			if s.Config.Verbose {
				fmt.Printf("[*] Scanning host: %s\n", host)
			}

			hostResult := s.scanHost(host)
			result.OpenPorts = append(result.OpenPorts, hostResult.OpenPorts...)
			result.ClosedPorts += hostResult.ClosedPorts
			result.FilteredPorts += hostResult.FilteredPorts
			result.Vulnerabilities = append(result.Vulnerabilities, hostResult.Vulnerabilities...)
		}
	}

	result.Duration = time.Since(startTime)

	sort.Slice(result.OpenPorts, func(i, j int) bool {
		return result.OpenPorts[i].Port < result.OpenPorts[j].Port
	})

	return result, nil
}

func (s *Scanner) resolveTarget(target string) ([]string, error) {
	if strings.Contains(target, "/") {
		return s.expandCIDR(target)
	}

	if net.ParseIP(target) != nil {
		return []string{target}, nil
	}

	ips, err := net.LookupHost(target)
	if err != nil {
		return nil, err
	}

	return ips, nil
}

func (s *Scanner) expandCIDR(cidr string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}

	var hosts []string
	for ip := ip.Mask(ipnet.Mask); ipnet.Contains(ip); incrementIP(ip) {
		hosts = append(hosts, ip.String())
	}

	if len(hosts) > 2 {
		hosts = hosts[1 : len(hosts)-1]
	}

	if len(hosts) > 256 {
		return nil, fmt.Errorf("CIDR range too large: %d hosts", len(hosts))
	}

	return hosts, nil
}

func incrementIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

func (s *Scanner) scanHost(host string) *ScanResult {
	result := &ScanResult{
		Host: host,
	}

	portChan := make(chan int, len(s.Ports))
	resultChan := make(chan PortInfo, len(s.Ports))

	var wg sync.WaitGroup
	for i := 0; i < s.Config.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range portChan {
				portInfo := s.scanPort(host, port)
				resultChan <- portInfo
			}
		}()
	}

	for _, port := range s.Ports {
		portChan <- port
	}
	close(portChan)

	go func() {
		wg.Wait()
		close(resultChan)
	}()

	for portInfo := range resultChan {
		switch portInfo.State {
		case "open":
			result.OpenPorts = append(result.OpenPorts, portInfo)
			s.mu.Lock()
			s.openPorts[portInfo.Port] = true
			s.mu.Unlock()
			vulns := s.checkVulnerabilities(host, portInfo)
			result.Vulnerabilities = append(result.Vulnerabilities, vulns...)
		case "closed":
			result.ClosedPorts++
		case "filtered":
			result.FilteredPorts++
		}
	}

	return result
}

func (s *Scanner) scanPort(host string, port int) PortInfo {
	portInfo := PortInfo{
		Port:     port,
		Protocol: "tcp",
		State:    "filtered",
	}

	address := fmt.Sprintf("%s:%d", host, port)
	conn, err := net.DialTimeout("tcp", address, s.Config.Timeout)

	if err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			portInfo.State = "filtered"
		} else if strings.Contains(err.Error(), "connection refused") {
			portInfo.State = "closed"
		}
		return portInfo
	}
	defer conn.Close()

	portInfo.State = "open"
	portInfo.Service = s.identifyService(port, conn)
	portInfo.Banner = s.grabBanner(conn, port)

	return portInfo
}

func (s *Scanner) identifyService(port int, conn net.Conn) string {
	commonServices := map[int]string{
		21:    "ftp",
		22:    "ssh",
		23:    "telnet",
		25:    "smtp",
		53:    "dns",
		80:    "http",
		110:   "pop3",
		143:   "imap",
		443:   "https",
		445:   "smb",
		993:   "imaps",
		995:   "pop3s",
		3306:  "mysql",
		3389:  "rdp",
		5432:  "postgresql",
		5900:  "vnc",
		6379:  "redis",
		8080:  "http-proxy",
		8443:  "https-alt",
		27017: "mongodb",
	}

	if service, ok := commonServices[port]; ok {
		return service
	}

	return "unknown"
}

func (s *Scanner) grabBanner(conn net.Conn, port int) string {
	conn.SetReadDeadline(time.Now().Add(1 * time.Second))

	buffer := make([]byte, 1024)
	n, err := conn.Read(buffer)
	if err != nil || n == 0 {
		return ""
	}

	banner := strings.TrimSpace(string(buffer[:n]))
	banner = strings.Map(func(r rune) rune {
		if r >= 32 && r <= 126 {
			return r
		}
		return -1
	}, banner)

	if len(banner) > 200 {
		banner = banner[:200]
	}

	return banner
}

func (s *Scanner) checkVulnerabilities(host string, portInfo PortInfo) []Vulnerability {
	var vulns []Vulnerability

	portVulns, exists := s.Vulnerabilities[portInfo.Port]
	if !exists {
		return vulns
	}

	for _, vuln := range portVulns {
		detectedVuln := vuln
		detectedVuln.Host = host
		detectedVuln.Port = portInfo.Port
		detectedVuln.Service = portInfo.Service

		if s.Config.Verbose {
			fmt.Printf("[!] Potential vulnerability on %s:%d - %s\n",
				host, portInfo.Port, vuln.ID)
		}

		vulns = append(vulns, detectedVuln)
	}

	return vulns
}

func (s *Scanner) GetOpenPorts() []int {
	s.mu.Lock()
	defer s.mu.Unlock()

	var openPorts []int
	for port := range s.openPorts {
		openPorts = append(openPorts, port)
	}
	sort.Ints(openPorts)
	return openPorts
}

func PortToString(port int) string {
	return strconv.Itoa(port)
}

func FormatDuration(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	if d < time.Minute {
		return fmt.Sprintf("%.2fs", d.Seconds())
	}
	return fmt.Sprintf("%dm%ds", int(d.Minutes()), int(d.Seconds())%60)
}
