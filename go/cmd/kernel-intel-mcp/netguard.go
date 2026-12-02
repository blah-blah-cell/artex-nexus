package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	defaultSyzbotBaseURL       = "https://syzkaller.appspot.com"
	defaultSashikoRemoteURL    = "https://sashiko.dev"
	defaultSashikoLocalBaseURL = "http://127.0.0.1:8080"
	maxRemoteBodyBytes         = 4 * 1024 * 1024 // 4 MiB for multi-part patchset/review JSON
	maxArtifactBytes           = 256 * 1024      // 256 KiB for text artifacts / logs
	userAgentHeader            = "artex-nexus-kernel-intel/0.6.0"
)

var (
	allowedSyzbotHosts = map[string]bool{
		"syzkaller.appspot.com":     true,
		"www.syzkaller.appspot.com": true,
	}

	allowedSashikoRemoteHosts = map[string]bool{
		"sashiko.dev":         true,
		"gcc.sashiko.dev":     true,
		"sashiko.sashiko.dev": true,
	}

	extraBlockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),      // CGNAT
		netip.MustParsePrefix("192.0.0.0/24"),       // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),       // TEST-NET-1
		netip.MustParsePrefix("198.18.0.0/15"),      // Benchmarking
		netip.MustParsePrefix("198.51.100.0/24"),    // TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),     // TEST-NET-3
		netip.MustParsePrefix("240.0.0.0/4"),        // Reserved
		netip.MustParsePrefix("255.255.255.255/32"), // Limited broadcast
		netip.MustParsePrefix("64:ff9b::/96"),       // NAT64 well-known
		netip.MustParsePrefix("64:ff9b:1::/48"),     // NAT64 local-use
		netip.MustParsePrefix("2001:db8::/32"),      // Documentation
		netip.MustParsePrefix("2002::/16"),          // 6to4
	}
)

func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	for _, pfx := range extraBlockedPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func newSSRFHardenedClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("DNS returned no addresses for %s", host)
			}
			for _, ip := range ips {
				if isBlockedIP(ip) {
					return nil, fmt.Errorf("SSRF guard blocked connection to private/reserved IP %s (%s)", ip.String(), host)
				}
			}
			var lastErr error
			for _, ip := range ips {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newLoopbackClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		ResponseHeaderTimeout: 15 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if !isLoopbackHost(host) {
				return nil, fmt.Errorf("local Sashiko client only permits loopback hosts, refused %q", host)
			}
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("local Sashiko client resolved no IP addresses for %s", host)
			}
			for _, ip := range ips {
				if !ip.IsLoopback() {
					return nil, fmt.Errorf("local Sashiko client refused non-loopback IP %s for %s", ip.String(), host)
				}
			}
			var lastErr error
			for _, ip := range ips {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// resolveSashikoBase maps a target selector ("sashiko.dev", "gcc", "self", "local", or explicit allowlisted URL)
// to a validated base URL, canonical host key for credential scoping, and whether it is a local loopback daemon.
func resolveSashikoBase(target, localBaseURL string) (baseURL, credHost string, isLocal bool, err error) {
	t := strings.TrimSpace(target)
	if t == "" || strings.EqualFold(t, "remote") || strings.EqualFold(t, "sashiko.dev") || strings.EqualFold(t, "linux") {
		return defaultSashikoRemoteURL, "sashiko.dev", false, nil
	}
	if strings.EqualFold(t, "gcc") || strings.EqualFold(t, "gcc.sashiko.dev") {
		return "https://gcc.sashiko.dev", "gcc.sashiko.dev", false, nil
	}
	if strings.EqualFold(t, "self") || strings.EqualFold(t, "sashiko.sashiko.dev") {
		return "https://sashiko.sashiko.dev", "sashiko.sashiko.dev", false, nil
	}

	configuredLocal := strings.TrimSpace(localBaseURL)
	if configuredLocal == "" {
		configuredLocal = defaultSashikoLocalBaseURL
	}
	localParsed, localErr := url.Parse(configuredLocal)
	localValid := localErr == nil && (localParsed.Scheme == "http" || localParsed.Scheme == "https") &&
		localParsed.User == nil && isLoopbackHost(localParsed.Hostname())

	if strings.EqualFold(t, "local") {
		if !localValid {
			return "", "", false, fmt.Errorf("invalid local Sashiko daemon URL %q (must be loopback http/https)", configuredLocal)
		}
		return strings.TrimRight(localParsed.Scheme+"://"+localParsed.Host, "/"), "local:" + localParsed.Host, true, nil
	}

	u, perr := url.Parse(t)
	if perr != nil {
		return "", "", false, fmt.Errorf("invalid Sashiko target URL: %w", perr)
	}
	if u.User != nil {
		return "", "", false, errors.New("URL userinfo is prohibited")
	}
	host := strings.ToLower(u.Hostname())
	if allowedSashikoRemoteHosts[host] {
		if !strings.EqualFold(u.Scheme, "https") {
			return "", "", false, errors.New("remote Sashiko targets require HTTPS")
		}
		if u.Port() != "" {
			return "", "", false, errors.New("custom ports are prohibited on remote Sashiko targets")
		}
		return "https://" + host, host, false, nil
	}
	if localValid && strings.EqualFold(u.Scheme, localParsed.Scheme) && strings.EqualFold(u.Host, localParsed.Host) {
		return strings.TrimRight(localParsed.Scheme+"://"+localParsed.Host, "/"), "local:" + localParsed.Host, true, nil
	}
	return "", "", false, fmt.Errorf("Sashiko target host %q is not allowlisted [sashiko.dev, gcc.sashiko.dev, sashiko.sashiko.dev, configured local daemon]", host)
}
