package main

import (
	"strings"
	"time"
)

type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

type Vulnerability struct {
	ID          string    `json:"id"`
	Host        string    `json:"host"`
	Port        int       `json:"port"`
	Service     string    `json:"service"`
	Severity    Severity  `json:"severity"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	CVE         string    `json:"cve,omitempty"`
	CVSS        float64   `json:"cvss,omitempty"`
	Remediation string    `json:"remediation"`
	References  []string  `json:"references"`
	DetectedAt  time.Time `json:"detected_at"`
}

type VulnerabilityDatabase struct {
	entries map[int][]VulnerabilityTemplate
}

type VulnerabilityTemplate struct {
	ID          string
	Severity    Severity
	Title       string
	Description string
	CVE         string
	CVSS        float64
	Remediation string
	References  []string
	MatchFunc   func(string, int) bool
}

func GetCommonVulnerabilities() map[int][]Vulnerability {
	db := buildVulnerabilityDatabase()
	return db.toPortVulnerabilityMap()
}

func buildVulnerabilityDatabase() *VulnerabilityDatabase {
	db := &VulnerabilityDatabase{
		entries: make(map[int][]VulnerabilityTemplate),
	}

	db.addFTP()
	db.addSSH()
	db.addTelnet()
	db.addSMTP()
	db.addHTTP()
	db.addSMB()
	db.addDatabase()
	db.addRemoteAccess()
	db.addCacheServices()
	
	return db
}

func (db *VulnerabilityDatabase) addFTP() {
	port := 21
	db.entries[port] = append(db.entries[port], VulnerabilityTemplate{
		ID:          "NET-001",
		Severity:    SeverityHigh,
		Title:       "FTP Service Detected",
		Description: "FTP transmits data including credentials in cleartext. Attackers on the same network can intercept sensitive information.",
		CVE:         "N/A",
		CVSS:        7.5,
		Remediation: "Replace FTP with SFTP or FTPS. If FTP must be used, restrict access to trusted IPs and use strong authentication.",
		References:  []string{"https://www.openssh.com/", "https://filezilla-project.org/"},
	})

	db.entries[port] = append(db.entries[port], VulnerabilityTemplate{
		ID:          "NET-002",
		Severity:    SeverityCritical,
		Title:       "Anonymous FTP Access",
		Description: "FTP server allows anonymous login which may expose sensitive files to unauthorized users.",
		CVE:         "N/A",
		CVSS:        9.1,
		Remediation: "Disable anonymous FTP access. Implement proper authentication and access controls.",
		References:  []string{"https://cwe.mitre.org/data/definitions/287.html"},
		MatchFunc: func(banner string, port int) bool {
			return strings.Contains(strings.ToLower(banner), "anonymous")
		},
	})
}

func (db *VulnerabilityDatabase) addSSH() {
	port := 22
	db.entries[port] = append(db.entries[port], VulnerabilityTemplate{
		ID:          "NET-010",
		Severity:    SeverityMedium,
		Title:       "SSH Service Exposed",
		Description: "SSH service is accessible from the network. Ensure strong authentication and key-based access is configured.",
		CVE:         "N/A",
		CVSS:        5.0,
		Remediation: "Use key-based authentication, disable password auth, implement fail2ban, restrict access by IP.",
		References:  []string{"https://www.ssh.com/academy/ssh/hardening"},
	})

	db.entries[port] = append(db.entries[port], VulnerabilityTemplate{
		ID:          "NET-011",
		Severity:    SeverityHigh,
		Title:       "Weak SSH Protocol Version",
		Description: "SSH-1 protocol is deprecated and contains cryptographic weaknesses that can be exploited.",
		CVE:         "CVE-2001-0362",
		CVSS:        7.5,
		Remediation: "Configure SSH server to only accept SSH-2 protocol. Update sshd_config with 'Protocol 2'.",
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2001-0362"},
		MatchFunc: func(banner string, port int) bool {
			return strings.Contains(strings.ToLower(banner), "ssh-1") || 
			       strings.Contains(strings.ToLower(banner), "protocol 1")
		},
	})
}

func (db *VulnerabilityDatabase) addTelnet() {
	port := 23
	db.entries[port] = append(db.entries[port], VulnerabilityTemplate{
		ID:          "NET-020",
		Severity:    SeverityCritical,
		Title:       "Telnet Service Detected",
		Description: "Telnet transmits all data including passwords in cleartext. This is a severe security risk.",
		CVE:         "N/A",
		CVSS:        9.8,
		Remediation: "Disable Telnet immediately. Use SSH for remote access. Telnet should never be used on production systems.",
		References:  []string{"https://cwe.mitre.org/data/definitions/319.html"},
	})
}

func (db *VulnerabilityDatabase) addSMTP() {
	port := 25
	db.entries[port] = append(db.entries[port], VulnerabilityTemplate{
		ID:          "NET-030",
		Severity:    SeverityMedium,
		Title:       "Open SMTP Relay",
		Description: "SMTP server may be configured as an open relay, allowing spammers to send emails through this server.",
		CVE:         "N/A",
		CVSS:        6.5,
		Remediation: "Configure SMTP authentication and relay restrictions. Implement SPF, DKIM, and DMARC.",
		References:  []string{"https://www.spamhaus.org/operation/what-is-an-open-relay/"},
	})

	db.entries[port] = append(db.entries[port], VulnerabilityTemplate{
		ID:          "NET-031",
		Severity:    SeverityMedium,
		Title:       "SMTP Without Encryption",
		Description: "SMTP service does not enforce TLS encryption, potentially exposing email content.",
		CVE:         "N/A",
		CVSS:        5.3,
		Remediation: "Enable STARTTLS or SMTPS. Configure mandatory TLS for email transmission.",
		References:  []string{"https://datatracker.ietf.org/doc/html/rfc3207"},
	})
}

func (db *VulnerabilityDatabase) addHTTP() {
	for _, port := range []int{80, 8080} {
		db.entries[port] = append(db.entries[port], VulnerabilityTemplate{
			ID:          "NET-040",
			Severity:    SeverityMedium,
			Title:       "Unencrypted HTTP Service",
			Description: "HTTP service transmits data in cleartext. Sensitive information may be intercepted.",
			CVE:         "N/A",
			CVSS:        5.3,
			Remediation: "Redirect all HTTP traffic to HTTPS. Implement HSTS header.",
			References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"},
		})
	}

	for _, port := range []int{443, 8443} {
		db.entries[port] = append(db.entries[port], VulnerabilityTemplate{
			ID:          "NET-041",
			Severity:    SeverityInfo,
			Title:       "HTTPS Service Detected",
			Description: "HTTPS service detected. Verify certificate validity and TLS configuration.",
			CVE:         "N/A",
			CVSS:        0.0,
			Remediation: "Ensure TLS 1.2+ is enforced. Disable weak cipher suites. Keep certificates updated.",
			References:  []string{"https://www.ssllabs.com/ssltest/"},
		})
	}
}

func (db *VulnerabilityDatabase) addSMB() {
	port := 445
	db.entries[port] = append(db.entries[port], VulnerabilityTemplate{
		ID:          "NET-050",
		Severity:    SeverityCritical,
		Title:       "SMB Service Exposed",
		Description: "SMB/CIFS service is accessible. This port is commonly targeted by ransomware and worms.",
		CVE:         "CVE-2017-0144",
		CVSS:        9.8,
		Remediation: "Block SMB from external networks. Disable SMBv1. Apply latest security patches.",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2017-0144"},
	})

	db.entries[port] = append(db.entries[port], VulnerabilityTemplate{
		ID:          "NET-051",
		Severity:    SeverityCritical,
		Title:       "EternalBlue Vulnerability",
		Description: "System may be vulnerable to EternalBlue exploit (MS17-010). This was used in WannaCry ransomware.",
		CVE:         "CVE-2017-0144",
		CVSS:        9.8,
		Remediation: "Apply MS17-010 patch immediately. Disable SMBv1. Use network segmentation.",
		References:  []string{
			"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2017-0144",
			"https://github.com/rapid7/metasploit-framework/tree/master/modules/exploits/windows/smb",
		},
	})
}

func (db *VulnerabilityDatabase) addDatabase() {
	db.entries[3306] = append(db.entries[3306], VulnerabilityTemplate{
		ID:          "NET-060",
		Severity:    SeverityHigh,
		Title:       "MySQL Service Exposed",
		Description: "MySQL database is accessible from the network. Ensure proper authentication and access controls.",
		CVE:         "N/A",
		CVSS:        7.5,
		Remediation: "Bind MySQL to localhost only. Use strong passwords. Implement network ACLs.",
		References:  []string{"https://dev.mysql.com/doc/refman/8.0/en/security-guidelines.html"},
	})

	db.entries[5432] = append(db.entries[5432], VulnerabilityTemplate{
		ID:          "NET-061",
		Severity:    SeverityHigh,
		Title:       "PostgreSQL Service Exposed",
		Description: "PostgreSQL database is accessible from the network. Review pg_hba.conf for access restrictions.",
		CVE:         "N/A",
		CVSS:        7.5,
		Remediation: "Configure pg_hba.conf properly. Use SSL connections. Implement strong authentication.",
		References:  []string{"https://www.postgresql.org/docs/current/auth-pg-hba-conf.html"},
	})

	db.entries[27017] = append(db.entries[27017], VulnerabilityTemplate{
		ID:          "NET-062",
		Severity:    SeverityCritical,
		Title:       "MongoDB Without Authentication",
		Description: "MongoDB may be running without authentication, exposing all data to unauthorized access.",
		CVE:         "N/A",
		CVSS:        9.8,
		Remediation: "Enable authentication. Create admin user. Bind to localhost. Use TLS.",
		References:  []string{"https://www.mongodb.com/docs/manual/security/"},
	})
}

func (db *VulnerabilityDatabase) addRemoteAccess() {
	db.entries[3389] = append(db.entries[3389], VulnerabilityTemplate{
		ID:          "NET-070",
		Severity:    SeverityHigh,
		Title:       "RDP Service Exposed",
		Description: "Remote Desktop Protocol is accessible. RDP is a common target for brute force attacks.",
		CVE:         "CVE-2019-0708",
		CVSS:        9.8,
		Remediation: "Use Network Level Authentication. Implement account lockout. Consider RDP gateway.",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2019-0708"},
	})

	db.entries[5900] = append(db.entries[5900], VulnerabilityTemplate{
		ID:          "NET-071",
		Severity:    SeverityHigh,
		Title:       "VNC Service Detected",
		Description: "VNC service is accessible. VNC often uses weak authentication and unencrypted connections.",
		CVE:         "N/A",
		CVSS:        7.5,
		Remediation: "Use VNC over SSH tunnel. Enable VNC password. Consider alternative remote access solutions.",
		References:  []string{"https://www.realvnc.com/en/connect/articles/securing-vnc/"},
	})
}

func (db *VulnerabilityDatabase) addCacheServices() {
	db.entries[6379] = append(db.entries[6379], VulnerabilityTemplate{
		ID:          "NET-080",
		Severity:    SeverityCritical,
		Title:       "Redis Service Exposed",
		Description: "Redis is accessible without authentication by default. Attackers can read/write all cached data.",
		CVE:         "N/A",
		CVSS:        9.8,
		Remediation: "Enable Redis authentication. Bind to localhost. Use protected-mode. Disable dangerous commands.",
		References:  []string{"https://redis.io/topics/security"},
	})
}

func (db *VulnerabilityDatabase) toPortVulnerabilityMap() map[int][]Vulnerability {
	result := make(map[int][]Vulnerability)
	
	for port, templates := range db.entries {
		for _, template := range templates {
			vuln := Vulnerability{
				ID:          template.ID,
				Severity:    template.Severity,
				Title:       template.Title,
				Description: template.Description,
				CVE:         template.CVE,
				CVSS:        template.CVSS,
				Remediation: template.Remediation,
				References:  template.References,
				DetectedAt:  time.Now(),
			}
			result[port] = append(result[port], vuln)
		}
	}
	
	return result
}

func GetSeverityColor(severity Severity) string {
	switch severity {
	case SeverityCritical:
		return "red"
	case SeverityHigh:
		return "orange"
	case SeverityMedium:
		return "yellow"
	case SeverityLow:
		return "blue"
	case SeverityInfo:
		return "green"
	default:
		return "white"
	}
}

func GetSeverityScore(severity Severity) int {
	switch severity {
	case SeverityCritical:
		return 10
	case SeverityHigh:
		return 8
	case SeverityMedium:
		return 5
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 0
	default:
		return 0
	}
}
