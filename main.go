package main

import (
	"log"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

func main() {
	// Listen on localhost UDP port 5356
	conn, err := net.ListenUDP("udp", &net.UDPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: 53,
	})
	if err != nil {
		log.Fatal("Failed to listen:", err)
	}
	defer conn.Close()

	log.Println("DNS server listening on 127.0.0.1:53")
	entries, err := os.ReadDir("./lists")
	if err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				if err := LoadBlocklist("./lists/" + entry.Name()); err != nil {
					log.Printf("Warning loading %s: %v", entry.Name(), err)
				} else {
					log.Printf("Loaded blocklist: %s", entry.Name())
				}
			}
		}
	} else {
		log.Printf("Failed to read lists directory: %v", err)
	}
	cleanupStaleEntries()

	go func() {
		// Start HTTP server here
		app := http.NewServeMux()
		SetupRoutes(app)
		log.Println("Started HTTP server on port 8000")
		err := http.ListenAndServe(":8000", app)
		if err != nil {
			log.Fatalf("HTTP server crashed: %v", err)
		}
	}()

	go func() {
		blockPage := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Blocked by DNS Pi-Hole</title>
<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}main{text-align:center;padding:2rem;border:1px solid #334155;border-radius:12px;background:#1e293b}h1{color:#f87171;margin-top:0}</style>
</head>
<body><main><h1>Blocked by DNS Pi-Hole</h1><p>This domain is blocked by your local DNS filter.</p></main></body>
</html>`))
		})
		log.Println("Started block-page HTTP server on 127.0.0.1:80")
		if err := http.ListenAndServe("127.0.0.1:80", blockPage); err != nil {
			log.Printf("Block-page HTTP server (:80) unavailable: %v", err)
		}
	}()

	for {
		buffer := make([]byte, 4096)
		n, addr, err := conn.ReadFromUDP(buffer)
		if err != nil {
			log.Println("Error reading:", err)
			continue
		}

		go func(reqBuffer []byte, clientAddr *net.UDPAddr) {
			atomic.AddUint64(&TotalQueries, 1)

			log.Printf("Received %d bytes from %s", len(reqBuffer), clientAddr)
			log.Printf("Query (hex): %x", reqBuffer)

			if len(reqBuffer) < 12 {
				log.Printf("Query too short (< 12 bytes)")
				return
			}

			header := ParseDNSHeader(reqBuffer)
			log.Printf("Header - ID: %d, Flags: 0x%04x, Questions: %d", header.ID, header.Flags, header.QdCount)

			domain, endOffset := ParseDomainName(reqBuffer, 12)
			log.Printf("Domain: '%s' (name ends at offset %d)", domain, endOffset)

			// Parse query type and class
			var qtype, qclass uint16
			if endOffset+4 <= len(reqBuffer) {
				qtype = uint16(reqBuffer[endOffset])<<8 | uint16(reqBuffer[endOffset+1])
				qclass = uint16(reqBuffer[endOffset+2])<<8 | uint16(reqBuffer[endOffset+3])
			}

			qtypeStr := "UNKNOWN"
			switch qtype {
			case 1:
				qtypeStr = "A"
			case 28:
				qtypeStr = "AAAA"
			case 5:
				qtypeStr = "CNAME"
			case 15:
				qtypeStr = "MX"
			}

			log.Printf("Query Type: %s (%d), Class: %d", qtypeStr, qtype, qclass)

			isBlocked := IsBlocked(domain)
			if !isBlocked {
				// Open a temporary connection to an upstream DNS server
				upstreamConn, err := net.Dial("udp", "1.1.1.1:53")
				if err != nil {
					log.Printf("Failed to dial upstream: %v", err)
					return
				}
				defer upstreamConn.Close()

				// Forward the exact raw buffer we received from the client
				_, err = upstreamConn.Write(reqBuffer)
				if err != nil {
					log.Printf("Failed to forward upstream: %v", err)
					return
				}

				// Set deadline BEFORE reading to prevent hanging
				upstreamConn.SetReadDeadline(time.Now().Add(2 * time.Second))

				// Read the upstream response
				upstreamResponse := make([]byte, 4096)
				respN, err := upstreamConn.Read(upstreamResponse)
				if err != nil {
					log.Printf("Failed to read from upstream: %v", err)
					return
				}

				// Send the authentic response straight back to your client
				_, err = conn.WriteToUDP(upstreamResponse[:respN], clientAddr)
				if err != nil {
					log.Printf("Failed sending upstream response to client: %v", err)
				}
			} else {
				atomic.AddUint64(&BlockedQueries, 1)
				// Call your existing BuildDNSResponse for blocks
				response := BuildDNSResponse(header, reqBuffer, domain, qtype, true)
				conn.WriteToUDP(response, clientAddr)
			}
		}(buffer[:n], addr)
	}
}
