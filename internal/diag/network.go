package diag

import (
	"net"
	"net/url"
	"os"
	"runtime"
	"strings"
)

// Network is network.json: this host's network configuration. It names the
// host's own interfaces and addresses (support needs them; the README says
// so), never a proxy credential.
type Network struct {
	Interfaces   []Interface `json:"interfaces"`
	DefaultRoute string      `json:"default_route"`
	DNS          DNSConfig   `json:"dns"`
	Proxy        []ProxyVar  `json:"proxy_environment"`
}

// Interface is one network interface.
type Interface struct {
	Name      string    `json:"name"`
	Up        bool      `json:"up"`
	Loopback  bool      `json:"loopback"`
	MTU       int       `json:"mtu"`
	Addresses []Address `json:"addresses"`
}

// Address is one interface address and its class.
type Address struct {
	CIDR  string `json:"cidr"`
	Class string `json:"class"` // loopback, link-local, private, public
}

// DNSConfig is the resolver configuration where the platform exposes it as
// a readable file.
type DNSConfig struct {
	Source      string   `json:"source"`
	Nameservers []string `json:"nameservers,omitempty"`
	Search      []string `json:"search,omitempty"`
	Note        string   `json:"note,omitempty"`
}

// ProxyVar is one proxy environment variable. Value is scheme://host:port
// for a proxy URL (credentials never kept), "set" for NO_PROXY, or a note.
type ProxyVar struct {
	Name  string `json:"name"`
	Set   bool   `json:"set"`
	Value string `json:"value,omitempty"`
}

// proxyVars are the variables the agent's HTTP clients honour.
var proxyVars = []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"}

func collectNetwork() Network {
	n := Network{DefaultRoute: unavailable, DNS: resolverConfig()}
	if ifs, err := net.Interfaces(); err == nil {
		for _, ifc := range ifs {
			i := Interface{Name: ifc.Name, Up: ifc.Flags&net.FlagUp != 0, Loopback: ifc.Flags&net.FlagLoopback != 0, MTU: ifc.MTU}
			if addrs, err := ifc.Addrs(); err == nil {
				for _, a := range addrs {
					if ipn, ok := a.(*net.IPNet); ok {
						i.Addresses = append(i.Addresses, Address{CIDR: ipn.String(), Class: addressClass(ipn.IP)})
					}
				}
			}
			n.Interfaces = append(n.Interfaces, i)
		}
	}
	if runtime.GOOS == "linux" {
		n.DefaultRoute = linuxDefaultRoute()
	}
	for _, name := range proxyVars {
		v, ok := os.LookupEnv(name)
		p := ProxyVar{Name: name, Set: ok}
		if ok {
			p.Value = proxyValue(name, v)
		}
		n.Proxy = append(n.Proxy, p)
	}
	return n
}

func addressClass(ip net.IP) string {
	switch {
	case ip.IsLoopback():
		return "loopback"
	case ip.IsLinkLocalUnicast():
		return "link-local"
	case ip.IsPrivate():
		return "private"
	default:
		return "public"
	}
}

// proxyValue keeps only scheme://host:port of a proxy URL: user name and
// password are dropped by building the value from those two fields alone.
func proxyValue(name, v string) string {
	if strings.EqualFold(name, "NO_PROXY") {
		return "set"
	}
	if v == "" {
		return "empty"
	}
	raw := v
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "set (not a valid URL)"
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
}

func resolverConfig() DNSConfig {
	if runtime.GOOS == "windows" {
		return DNSConfig{Source: "windows", Note: "not read; run \"ipconfig /all\" for the DNS servers"}
	}
	raw, err := readSmall("/etc/resolv.conf")
	if err != nil {
		return DNSConfig{Source: "/etc/resolv.conf", Note: unavailable}
	}
	d := DNSConfig{Source: "/etc/resolv.conf"}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "nameserver":
			d.Nameservers = append(d.Nameservers, f[1])
		case "search", "domain":
			d.Search = append(d.Search, f[1:]...)
		}
	}
	return d
}

// linuxDefaultRoute reads /proc/net/route and names the interface of the
// default route (destination 00000000), or "none".
func linuxDefaultRoute() string {
	raw, err := readSmall("/proc/net/route")
	if err != nil {
		return unavailable
	}
	for _, line := range strings.Split(raw, "\n")[1:] {
		f := strings.Fields(line)
		if len(f) > 2 && f[1] == "00000000" {
			return "present (via " + f[0] + ")"
		}
	}
	return "none"
}
