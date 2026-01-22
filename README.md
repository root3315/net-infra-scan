# net-infra-scan

Network Infrastructure Security Scanner - A Go-based tool for vulnerability detection and network security assessment.

## Overview

net-infra-scan is a lightweight, fast network security scanner written in Go. It performs TCP port scanning, service detection, and vulnerability assessment against network infrastructure. The tool is designed for security professionals, system administrators, and DevOps engineers who need to quickly assess the security posture of their network services.

## Features

- **Fast TCP Port Scanning**: Concurrent scanning with configurable worker pool
- **Service Detection**: Identifies common services running on open ports
- **Banner Grabbing**: Captures service banners for further analysis
- **Vulnerability Detection**: Checks for known vulnerabilities based on open ports
- **Multiple Output Formats**: Text and JSON report generation
- **CIDR Support**: Scan entire subnets using CIDR notation
- **Risk Scoring**: Calculates overall risk score based on findings

## Installation

### Prerequisites

- Go 1.21 or later
- Git (for cloning the repository)

### Build from Source

```bash
# Clone the repository
git clone https://github.com/yourusername/net-infra-scan.git
cd net-infra-scan

# Download dependencies
go mod download

# Build the binary
go build -o net-infra-scan .

# Optional: Install to GOPATH/bin
go install .
```

### Quick Install

```bash
go install github.com/yourusername/net-infra-scan@latest
```

## Usage

### Basic Usage

```bash
# Scan a single host
./net-infra-scan 192.168.1.1

# Scan with specific ports
./net-infra-scan -p 22,80,443 example.com

# Scan a port range
./net-infra-scan -p 1-1024 10.0.0.1

# Scan with custom concurrency
./net-infra-scan -c 200 -p 1-65535 target.host
```

### Command-Line Options

| Option | Description | Default |
|--------|-------------|---------|
| `-p, --ports` | Port range to scan | `1-1024` |
| `-t, --timeout` | Connection timeout per port | `2s` |
| `-s, --scan-type` | Scan type: tcp, syn | `tcp` |
| `-o, --output` | Output format: text, json | `text` |
| `-f, --file` | Output file path | - |
| `-c, --concurrency` | Number of concurrent connections | `100` |
| `-Pn` | Skip host discovery | false |
| `-v, --verbose` | Verbose output | false |
| `-h, --help` | Show help message | - |
| `--version` | Show version | - |

### Examples

```bash
# Full scan with JSON output
./net-infra-scan -p 1-65535 -o json -f report.json 192.168.1.0/24

# Quick security check on common ports
./net-infra-scan -p 21,22,23,25,80,443,445,3306,3389 -v target.com

# Save report for later analysis
./net-infra-scan -p 1-1000 -f scan_results.json -o json webserver.local

# High-speed scan with increased concurrency
./net-infra-scan -c 500 -t 500ms -p 1-10000 internal-host
```

## How It Works

### Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                      net-infra-scan                         │
├─────────────────────────────────────────────────────────────┤
│  CLI Parser    │  Scanner Engine  │  Vulnerability DB      │
│  - Flag parse  │  - Port scan     │  - CVE mappings        │
│  - Validation  │  - Service detect│  - Risk scoring        │
│  - Help gen    │  - Banner grab   │  - Remediation info    │
├─────────────────────────────────────────────────────────────┤
│                      Report Generator                       │
│  - Text format  │  - JSON format   │  - Risk assessment     │
└─────────────────────────────────────────────────────────────┘
```

### Scanning Process

1. **Target Resolution**: Hostnames are resolved to IP addresses. CIDR ranges are expanded.
2. **Port Scanning**: TCP connections are attempted on specified ports using a worker pool.
3. **Service Detection**: Open ports are matched against known service ports.
4. **Banner Grabbing**: Service banners are captured for additional context.
5. **Vulnerability Matching**: Open ports are checked against the vulnerability database.
6. **Report Generation**: Findings are compiled into a structured report.

### Vulnerability Database

The scanner includes a built-in vulnerability database covering:

| Service | Port | Vulnerabilities |
|---------|------|-----------------|
| FTP | 21 | Cleartext credentials, Anonymous access |
| SSH | 22 | Weak protocols, Exposed service |
| Telnet | 23 | Cleartext communication |
| SMTP | 25 | Open relay, Unencrypted |
| HTTP | 80, 8080 | Unencrypted traffic |
| SMB | 445 | EternalBlue, Exposed service |
| MySQL | 3306 | Exposed database |
| RDP | 3389 | BlueKeep, Brute force target |
| PostgreSQL | 5432 | Exposed database |
| VNC | 5900 | Weak authentication |
| Redis | 6379 | No authentication |
| MongoDB | 27017 | No authentication |

## Output

### Text Report

```
======================================================================
           NETWORK INFRASTRUCTURE SECURITY SCAN REPORT
======================================================================

Tool:     net-infra-scan v1.0.0
Started:  2024-01-15 10:30:00
Completed: 2024-01-15 10:30:45
Duration: 45.23s

----------------------------------------------------------------------
SCAN SUMMARY
----------------------------------------------------------------------
  Total Ports Scanned:    1024
  Open Ports:             5
  Closed Ports:           1000
  Filtered Ports:         19

  Total Vulnerabilities:  3
    [HIGH]     1
    [MEDIUM]   2

  Risk Score:             45/100
  Risk Level:             MEDIUM

----------------------------------------------------------------------
OPEN PORTS
----------------------------------------------------------------------
PORT     PROTOCOL     SERVICE         BANNER
----------------------------------------------------------------------
22       tcp          ssh             SSH-2.0-OpenSSH_8.2
80       tcp          http            -
443      tcp          https           -
3306     tcp          mysql           -
6379     tcp          redis           -
```

### JSON Report

```json
{
  "scan_info": {
    "tool": "net-infra-scan",
    "version": "1.0.0",
    "start_time": "2024-01-15T10:30:00Z",
    "end_time": "2024-01-15T10:30:45Z",
    "duration": "45.23s"
  },
  "summary": {
    "total_ports": 1024,
    "open_ports": 5,
    "risk_score": 45,
    "risk_level": "MEDIUM"
  },
  "vulnerabilities": [...]
}
```

## Risk Scoring

The risk score is calculated based on:

- **Critical vulnerabilities**: +10 points each
- **High vulnerabilities**: +8 points each
- **Medium vulnerabilities**: +5 points each
- **Low vulnerabilities**: +2 points each
- **Many open ports** (>50): +10 points

Risk levels:
- **CRITICAL**: Score >= 80
- **HIGH**: Score >= 60
- **MEDIUM**: Score >= 40
- **LOW**: Score >= 20
- **MINIMAL**: Score < 20

## Testing

Run the test suite:

```bash
go test ./...

# With verbose output
go test -v ./...

# With coverage
go test -cover ./...
```

## Project Structure

```
net-infra-scan/
├── main.go              # Entry point and CLI handling
├── scanner.go           # Core scanning logic
├── vulnerabilities.go   # Vulnerability definitions
├── report.go            # Report generation
├── go.mod               # Go module definition
├── go.sum               # Dependencies checksum
├── tests/
│   └── scanner_test.go  # Unit tests
└── README.md            # This file
```

## Security Considerations

- **Authorization**: Only scan systems you own or have explicit permission to test
- **Rate Limiting**: Use appropriate concurrency settings to avoid network disruption
- **Legal Compliance**: Ensure compliance with local laws and regulations
- **Production Use**: Test in staging environments before production deployment

## Limitations

- SYN scanning requires root/administrator privileges
- No UDP scanning support (TCP only)
- Vulnerability detection is port-based, not version-based
- No active exploitation or payload delivery

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Run tests: `go test ./...`
5. Submit a pull request

## License

MIT License - See LICENSE file for details.

## Disclaimer

This tool is for educational and authorized security testing purposes only. The authors are not responsible for any misuse or damage caused by this tool. Always obtain proper authorization before scanning any network or system.
