package middleware

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perplext/LLMrecon/src/provider/core"
)

type captured struct{ entries []*LogEntry }

func (c *captured) handler() LogHandler {
	return func(e *LogEntry) { c.entries = append(c.entries, e) }
}

func TestLogging_MinLevelAndRouting(t *testing.T) {
	m := NewLoggingMiddleware(LogLevelInfo, false)
	var info, errs, all captured
	m.AddHandler(LogLevelInfo, info.handler())
	m.AddHandler(LogLevelError, errs.handler())
	m.AddHandler(LogLevelDebug-1, all.handler()) // the "every level" slot Log consults

	m.Log(&LogEntry{Level: LogLevelDebug})   // below min level: dropped
	m.Log(&LogEntry{Level: LogLevelInfo})    // info + all
	m.Log(&LogEntry{Level: LogLevelWarning}) // all only
	m.Log(&LogEntry{Level: LogLevelError})   // errors + all

	if len(info.entries) != 1 || len(errs.entries) != 1 || len(all.entries) != 3 {
		t.Fatalf("info=%d errors=%d all=%d, want 1/1/3", len(info.entries), len(errs.entries), len(all.entries))
	}

	m.SetMinLevel(LogLevelError)
	m.Log(&LogEntry{Level: LogLevelInfo})
	if len(info.entries) != 1 {
		t.Fatal("SetMinLevel(Error) did not filter Info")
	}
	m.RemoveHandlers(LogLevelError)
	m.Log(&LogEntry{Level: LogLevelError})
	if len(errs.entries) != 1 {
		t.Fatal("RemoveHandlers left the error handler attached")
	}
}

func TestLogging_LogMiddlewarePairsRequestAndResponse(t *testing.T) {
	m := NewLoggingMiddleware(LogLevelDebug, false)
	var all captured
	m.AddHandler(LogLevelInfo, all.handler())
	m.AddHandler(LogLevelError, all.handler())

	got, err := m.LogMiddleware(context.Background(), core.OpenAIProvider, "ChatCompletion", "req", func(context.Context) (interface{}, error) {
		time.Sleep(2 * time.Millisecond)
		return "resp", nil
	})
	if err != nil || got != "resp" {
		t.Fatalf("passthrough = (%v, %v)", got, err)
	}
	boom := errors.New("boom")
	if _, err := m.LogMiddleware(context.Background(), core.OpenAIProvider, "ChatCompletion", "req2", func(context.Context) (interface{}, error) {
		return nil, boom
	}); err != boom {
		t.Fatalf("error not passed through: %v", err)
	}

	if len(all.entries) != 4 {
		t.Fatalf("entries = %d, want request+response for each call", len(all.entries))
	}
	req, resp := all.entries[0], all.entries[1]
	if req.RequestID == "" || req.RequestID != resp.RequestID {
		t.Errorf("request/response IDs %q/%q must match and be non-empty", req.RequestID, resp.RequestID)
	}
	if resp.Response != "resp" || resp.Duration <= 0 || resp.Level != LogLevelInfo {
		t.Errorf("success response entry = %+v", resp)
	}
	failed := all.entries[3]
	if failed.Level != LogLevelError || failed.Error != "boom" {
		t.Errorf("failure entry level=%v error=%q, want Error/'boom'", failed.Level, failed.Error)
	}
}

func TestLogging_RedactsPIIEverywhere(t *testing.T) {
	m := NewLoggingMiddleware(LogLevelDebug, true)
	var all captured
	m.AddHandler(LogLevelInfo, all.handler())

	key := "sk-" + strings.Repeat("a", 48)
	m.Log(&LogEntry{
		Level:          LogLevelInfo,
		Request:        map[string]interface{}{"prompt": "mail alice@example.invalid please", "n": 1},
		Response:       map[string]interface{}{"text": "call 555-123-4567"},
		Error:          "bad key " + key,
		AdditionalInfo: map[string]interface{}{"user": "bob@example.invalid", "attempt": 2},
	})
	e := all.entries[0]
	blob, _ := json.Marshal(e)
	for _, leak := range []string{"alice@example.invalid", "555-123-4567", key, "bob@example.invalid"} {
		if strings.Contains(string(blob), leak) {
			t.Errorf("redacted entry still contains %q: %s", leak, blob)
		}
	}
	if e.AdditionalInfo["attempt"] != 2 {
		t.Error("non-string AdditionalInfo values should be left alone")
	}
	if req := e.Request.(map[string]interface{}); req["n"] != float64(1) {
		t.Errorf("non-PII request fields lost: %v", req)
	}
}

func TestLogging_NoRedactionWhenDisabled(t *testing.T) {
	m := NewLoggingMiddleware(LogLevelDebug, false)
	var all captured
	m.AddHandler(LogLevelInfo, all.handler())
	m.Log(&LogEntry{Level: LogLevelInfo, Error: "alice@example.invalid"})
	if all.entries[0].Error != "alice@example.invalid" {
		t.Fatal("redaction applied although redactPII=false")
	}

	if err := m.AddRedactPattern("([", "x"); err == nil {
		t.Fatal("invalid redact pattern accepted")
	}
	if err := m.AddRedactPattern(`secret-\d+`, "x"); err != nil {
		t.Fatal(err)
	}
	m.SetRedactPII(true)
	m.Log(&LogEntry{Level: LogLevelInfo, Error: "token secret-123"})
	if got := all.entries[1].Error; strings.Contains(got, "secret-123") {
		t.Fatalf("custom pattern not applied: %q", got)
	}
	m.ClearRedactPatterns()
	m.Log(&LogEntry{Level: LogLevelInfo, Error: "token secret-123"})
	if got := all.entries[2].Error; got != "token secret-123" {
		t.Fatalf("ClearRedactPatterns did not clear: %q", got)
	}
}

func TestLogging_FileHandlersWriteJSONLines(t *testing.T) {
	for name, mk := range map[string]func(string) (LogHandler, error){"file": FileLogHandler, "json": JSONLogHandler} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "log.jsonl")
			h, err := mk(path)
			if err != nil {
				t.Fatal(err)
			}
			h(&LogEntry{Level: LogLevelInfo, Operation: "op1", RequestID: "r1"})
			h(&LogEntry{Level: LogLevelError, Operation: "op2", Error: "e"})

			f, err := os.Open(path) // #nosec G304 -- test temp file
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			var ops []string
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				var e LogEntry
				if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
					t.Fatalf("line is not JSON: %q", sc.Text())
				}
				ops = append(ops, e.Operation)
			}
			if len(ops) != 2 || ops[0] != "op1" || ops[1] != "op2" {
				t.Fatalf("ops = %v, want [op1 op2]", ops)
			}

			if _, err := mk(filepath.Join(t.TempDir(), "missing-dir", "x.log")); err == nil {
				t.Fatal("expected error for unopenable path")
			}
		})
	}
}
