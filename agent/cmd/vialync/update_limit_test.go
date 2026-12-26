package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestHTTPGetBodyLimitCapsResponses guards AGENT-P2-06: every metadata/checksum fetch is bounded. A declared
// Content-Length is only a pre-check; a chunked (length-less) stream is still cut off at limit+1.
func TestHTTPGetBodyLimitCapsResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exact":
			_, _ = w.Write(bytes.Repeat([]byte("a"), 1024))
		case "/over":
			_, _ = w.Write(bytes.Repeat([]byte("a"), 1025))
		case "/chunked":
			// No Content-Length: flush in small chunks so the response is chunked and the length is unknown.
			f, _ := w.(http.Flusher)
			for i := 0; i < 100; i++ {
				_, _ = w.Write(bytes.Repeat([]byte("b"), 100))
				if f != nil {
					f.Flush()
				}
			}
		case "/latest.json":
			_, _ = w.Write(bytes.Repeat([]byte(" "), maxMetaBytes+1))
		}
	}))
	defer srv.Close()

	if b, err := httpGetBodyLimit(srv.URL+"/exact", 1024, true); err != nil || len(b) != 1024 {
		t.Fatalf("exact-limit body = %d bytes, err=%v; want 1024 and no error", len(b), err)
	}
	if _, err := httpGetBodyLimit(srv.URL+"/over", 1024, true); err == nil {
		t.Fatal("a body one byte over the limit must be rejected")
	}
	if _, err := httpGetBodyLimit(srv.URL+"/chunked", 1024, true); err == nil {
		t.Fatal("a chunked stream without Content-Length must still be cut off")
	}
	if _, err := httpGetBodyLimit(srv.URL+"/exact", 0, true); err == nil {
		t.Fatal("a non-positive limit must clamp to 1 and reject a larger body")
	}
	if s, err := httpGetTrimmedLimit(srv.URL+"/exact", 2048); err != nil || len(s) != 1024 {
		t.Fatalf("trimmed fetch = %d chars, err=%v", len(s), err)
	}

	// The real metadata path applies the same cap (latest.json cannot be used as a memory-exhaustion vector).
	_, merr := fetchLatestManifest(srv.URL)
	if merr == nil {
		t.Fatal("an oversized latest.json must be rejected")
	}
	if !strings.Contains(merr.Error(), "上限") {
		t.Fatalf("the oversize error should name the limit, got %v", merr)
	}
}
