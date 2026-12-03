package mcp

import (
	"encoding/base64"
	"net/http"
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
