package redact

import (
	"fmt"
	"strings"
	"testing"
)

func buildBenchJSON(n int, withSecret bool) []byte {
	var sb strings.Builder
	sb.WriteString(`{"event":"tool_result","id":"ev-12345","body":{"items":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		if withSecret && i == n/2 {
			fmt.Fprintf(&sb, `{"id":"row-%d","title":"secret sk-ant-api03-1234567890abcdef1234567890abcdef","status":"ok"}`, i)
		} else {
			fmt.Fprintf(&sb, `{"id":"row-%d","title":"regular status message for item %d with no credentials","status":"ok"}`, i, i)
		}
	}
	sb.WriteString(`]}}`)
	return []byte(sb.String())
}

func BenchmarkWalkStringsClean(b *testing.B) {
	payload := buildBenchJSON(200, false)
	rule := &JSONRule{Own: map[string]bool{"event": true, "id": true}, Free: map[string]bool{"body": true}}
	noop := func(s string) string { return s }
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = walkStrings(payload, rule, noop)
	}
}

func BenchmarkWalkStringsRedact(b *testing.B) {
	payload := buildBenchJSON(200, true)
	rule := &JSONRule{Own: map[string]bool{"event": true, "id": true}, Free: map[string]bool{"body": true}}
	red := func(s string) string {
		if strings.Contains(s, "sk-ant-") {
			return "[REDACTED]"
		}
		return s
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = walkStrings(payload, rule, red)
	}
}

func BenchmarkMatcherReplace(b *testing.B) {
	vals := make([]string, 50)
	for i := range vals {
		vals[i] = fmt.Sprintf("secret-token-%04d-abcdef1234567890", i)
	}
	m := newMatcher(vals)
	text := strings.Repeat("The quick brown fox jumps over the lazy dog in a normal log line.\n", 500)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.Replace(text)
	}
}
