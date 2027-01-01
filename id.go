package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
)

// newUserID returns a 128-bit random hex ID. Collisions are impossible in practice.
func newUserID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failing is unrecoverable
	}
	return hex.EncodeToString(b)
}

// isValidUserID restricts IDs to lowercase hex, 16-64 chars.
// Anything not matching is rejected, which also kills path traversal.
func isValidUserID(id string) bool {
	if len(id) < 16 || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// blocklistPath maps a validated user ID to a safe path under ./lists.
// Even if validation is bypassed, the hash means no ".." can survive.
func blocklistPath(userID string) string {
	sum := sha256.Sum256([]byte(userID))
	return "./lists/" + hex.EncodeToString(sum[:16])
}