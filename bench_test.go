package main

import (
	"testing"
)

func setupBenchBlocklist() {
	mu.Lock()
	if blocklist == nil {
		blocklist = make(map[string]bool)
	}
	blocklist["pornhub.com"] = true
	blocklist["ads.doubleclick.net"] = true
	blocklist["tracking.example.org"] = true
	mu.Unlock()
}

func BenchmarkIsBlocked_DirectHit(b *testing.B) {
	setupBenchBlocklist()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = IsBlocked("pornhub.com")
	}
}

func BenchmarkIsBlocked_SubdomainHit(b *testing.B) {
	setupBenchBlocklist()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = IsBlocked("cdn.media.www.pornhub.com")
	}
}

func BenchmarkIsBlocked_Miss(b *testing.B) {
	setupBenchBlocklist()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = IsBlocked("api.v2.github.com")
	}
}

var sampleQuery = []byte{
	0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x03, 'w', 'w', 'w', 0x07, 'p', 'o', 'r', 'n', 'h', 'u', 'b', 0x03, 'c', 'o', 'm', 0x00,
	0x00, 0x01, 0x00, 0x01,
}

func BenchmarkParseDNSHeader(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_ = ParseDNSHeader(sampleQuery)
	}
}

func BenchmarkParseDomainName(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_, _ = ParseDomainName(sampleQuery, 12)
	}
}

func BenchmarkBuildDNSResponse_Blocked(b *testing.B) {
	hdr := ParseDNSHeader(sampleQuery)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = BuildDNSResponse(hdr, sampleQuery, "www.pornhub.com", 1, true)
	}
}
