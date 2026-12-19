package main

import (
	"strings"
	"testing"
)

// Compare the previous full log read with the new offset lookup on the same
// small local data set. Run with go test -bench=History -benchmem -run '^$'.
func BenchmarkHistory(b *testing.B) {
	board, err := NewTenantBoard("example", b.TempDir(), true)
	if err != nil {
		b.Fatal(err)
	}
	admin := &AgentCredential{Agent: "owner", Role: "admin", ID: "human-example"}
	for i := 1; i <= 512; i++ {
		if e := board.appendMessageUnlocked(Message{ID: i, ThreadID: i%8 + 1, Status: "released", Room: "general", Content: strings.Repeat("x", 1024)}); e != nil {
			b.Fatal(e)
		}
	}
	if _, _, err := board.ReadForAgent(admin, "general", 0, 20, 0); err != nil {
		b.Fatal(err)
	}
	b.Run("FullLog", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			e := board.withLock(false, func() error { _, e := board.loadMessagesUnlocked(); return e })
			if e != nil {
				b.Fatal(e)
			}
		}
	})
	b.Run("OneNew", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			rows, _, e := board.ReadForAgent(admin, "general", 0, 20, 511)
			if e != nil || len(rows) != 1 {
				b.Fatal("unexpected page", e)
			}
		}
	})
	b.Run("NoNew", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			rows, _, e := board.ReadForAgent(admin, "general", 0, 20, 512)
			if e != nil || len(rows) != 0 {
				b.Fatal("unexpected page", e)
			}
		}
	})
}
