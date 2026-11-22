// Package doctor runs the enrollment-time egress precheck: cloudflared needs
// outbound UDP and TCP 7844 to the Cloudflare edge, and Workers VPC requires
// the QUIC transport.
package doctor

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

var edgeHosts = []string{
	"region1.v2.argotunnel.com",
	"region2.v2.argotunnel.com",
}

const edgePort = "7844"

// Report is the result of one precheck.
type Report struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// Run executes all checks and returns reports. Exit-worthy failures are those
// with OK=false.
func Run(cloudflaredPath string) []Report {
	var reports []Report

	// 1. Transport binary present and new enough for Workers VPC (>= 2025.7.0).
	reports = append(reports, checkTransport(cloudflaredPath))

	// 2. TCP 7844 egress to both edge regions (HTTP/2 fallback transport).
	for _, host := range edgeHosts {
		reports = append(reports, checkTCP(host))
	}

	// 3. UDP 7844 reachability. A UDP "connect" cannot confirm delivery, so this
	//    check validates the socket can be created and DNS resolves; QUIC itself
	//    is verified by cloudflared at run time. Reported as advisory.
	for _, host := range edgeHosts {
		reports = append(reports, checkUDPAdvisory(host))
	}

	return reports
}

func checkTransport(path string) Report {
	if path == "" {
		path = os.Getenv("VERIFYX_CLOUDFLARED")
	}
	if path == "" {
		// Bundled name first, system cloudflared as source-build fallback.
		if _, err := exec.LookPath("verifyx-transport"); err == nil {
			path = "verifyx-transport"
		} else {
			path = "cloudflared"
		}
	}
	out, err := exec.Command(path, "--version").Output()
	if err != nil {
		return Report{Name: "connector transport", OK: false,
			Detail: fmt.Sprintf("binary %q not runnable: %v", path, err)}
	}
	version := strings.TrimSpace(string(out))
	// Transport --version prints e.g. "cloudflared version 2025.7.0 (built ...)"
	ok := versionAtLeast(version, "2025.7.0")
	detail := version
	if !ok {
		detail += " — Workers VPC requires transport >= 2025.7.0"
	}
	return Report{Name: "connector transport", OK: ok, Detail: detail}
}

// versionAtLeast reports whether the first x.y.z version found in `have`
// (e.g. "cloudflared version 2025.7.0 (built 2025-07-01)") is >= `want`.
func versionAtLeast(have, want string) bool {
	var wa, wb, wc int
	if _, err := fmt.Sscanf(want, "%d.%d.%d", &wa, &wb, &wc); err != nil {
		return false
	}
	for _, f := range strings.Fields(have) {
		f = strings.Trim(f, "()")
		var a, b, c int
		if n, err := fmt.Sscanf(f, "%d.%d.%d", &a, &b, &c); n >= 2 && err == nil {
			if a != wa {
				return a > wa
			}
			if b != wb {
				return b > wb
			}
			return c >= wc
		}
	}
	return false
}

func checkTCP(host string) Report {
	addr := net.JoinHostPort(host, edgePort)
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return Report{Name: "tcp_7844:" + host, OK: false, Detail: err.Error()}
	}
	_ = conn.Close()
	return Report{Name: "tcp_7844:" + host, OK: true, Detail: "reachable"}
}

func checkUDPAdvisory(host string) Report {
	addr := net.JoinHostPort(host, edgePort)
	conn, err := net.DialTimeout("udp", addr, 3*time.Second)
	if err != nil {
		return Report{Name: "udp_7844:" + host, OK: false, Detail: err.Error()}
	}
	_ = conn.Close()
	return Report{Name: "udp_7844:" + host, OK: true,
		Detail: "socket ok (QUIC delivery verified by cloudflared at run time)"}
}
