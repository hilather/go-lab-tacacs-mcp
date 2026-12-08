package mcp

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
)

func BenchmarkDiscover(b *testing.B) {
	h := mcpHarness(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got := mcpRPC(b, h.HTTP, h.Token, "server/discover", nil, nil)
		if got.StatusCode != 200 {
			b.Fatalf("status=%d", got.StatusCode)
		}
	}
}

func BenchmarkStatusTool(b *testing.B) {
	h := mcpHarness(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got := mcpRPC(b, h.HTTP, h.Token, "tools/call", map[string]any{
			"name":      "taclab.system.status.get",
			"arguments": map[string]any{},
		}, nil)
		if got.StatusCode != 200 || got.Err != nil {
			b.Fatalf("status=%d err=%+v", got.StatusCode, got.Err)
		}
	}
}

func BenchmarkStatusToolEncodedName(b *testing.B) {
	h := mcpHarness(b)
	const name = "taclab.system.status.get"
	encoded := "=?base64?" + base64.StdEncoding.EncodeToString([]byte(name)) + "?="
	headers := map[string]string{headerName: encoded}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got := mcpRPC(b, h.HTTP, h.Token, "tools/call", map[string]any{
			"name":      name,
			"arguments": map[string]any{},
		}, headers)
		if got.StatusCode != http.StatusBadRequest || got.Err == nil || got.Err.Code != codeHeaderMismatch {
			b.Fatalf("status=%d err=%+v", got.StatusCode, got.Err)
		}
	}
}

// BenchmarkToolsListLargeMcpName sends tools/list with a 512 KiB
// sentinel-shaped Mcp-Name header. The SDK never reads Mcp-Name for this
// method, so the adapter must not rewrite it (AGENTS.md 15% allocation cap).
func BenchmarkToolsListLargeMcpName(b *testing.B) {
	h := mcpHarness(b)
	value := "=?base64?" + strings.Repeat("A", 512*1024-len("=?base64??=")) + "?="
	headers := map[string]string{headerName: value}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got := mcpRPC(b, h.HTTP, h.Token, "tools/list", nil, headers)
		if got.StatusCode != http.StatusOK || got.Err != nil {
			b.Fatalf("status=%d err=%+v", got.StatusCode, got.Err)
		}
	}
}
