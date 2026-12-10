package ollama

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/common"
)

func TestQuery(t *testing.T) {
	var got chatRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" || r.Method != http.MethodPost {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":"hello"},"done":true}`))
	}))
	defer srv.Close()

	p := &Provider{Host: srv.URL, Model: "llama3.1", Client: srv.Client()}
	out, err := p.Query(context.Background(),
		[]common.Message{{Role: "system", Content: "s"}, {Role: "user", Content: "u"}},
		map[string]interface{}{"temperature": 0.0, "seed": 7, "ignored": true})
	if err != nil {
		t.Fatal(err)
	}
	if out != "hello" {
		t.Errorf("out = %q", out)
	}
	if got.Model != "llama3.1" || got.Stream || len(got.Messages) != 2 || got.Messages[1].Content != "u" {
		t.Errorf("request = %+v", got)
	}
	if _, ok := got.Options["ignored"]; ok || got.Options["temperature"] != 0.0 {
		t.Errorf("options = %v", got.Options)
	}
}

func TestQueryErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"model \"nope\" not found"}`))
	}))
	defer srv.Close()
	p := &Provider{Host: srv.URL, Model: "nope", Client: srv.Client()}
	if _, err := p.Query(context.Background(), nil, nil); err == nil {
		t.Fatal("expected error for 404 / model not found")
	}
}

func TestNewAndNormalizeHost(t *testing.T) {
	if _, err := New(""); err == nil {
		t.Error("empty model must error")
	}
	cases := map[string]string{
		"":                         DefaultHost,
		"127.0.0.1:11434":          "http://127.0.0.1:11434",
		"https://box.local:11434/": "https://box.local:11434",
	}
	for in, want := range cases {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestQueryDefaults(t *testing.T) {
	var got chatRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":"ok"}}`))
	}))
	defer srv.Close()

	p := &Provider{Host: srv.URL, Model: "m", Client: srv.Client(),
		Defaults: map[string]interface{}{"temperature": 0.7, "seed": 11, "think": false}}
	// A per-call option wins over the default; unset ones fall back.
	if _, err := p.Query(context.Background(), nil, map[string]interface{}{"temperature": 0.2}); err != nil {
		t.Fatal(err)
	}
	if got.Options["temperature"] != 0.2 || got.Options["seed"] != float64(11) {
		t.Errorf("options = %v", got.Options)
	}
	if got.Think == nil || *got.Think {
		t.Errorf("think = %v, want false from defaults", got.Think)
	}
}

func TestWithModel(t *testing.T) {
	p := &Provider{Host: "http://h", Model: "a", Defaults: map[string]interface{}{"seed": 1}}
	var _ common.ModelVariantProvider = p
	q, err := p.WithModel("b")
	if err != nil {
		t.Fatal(err)
	}
	qp := q.(*Provider)
	qp.Defaults["seed"] = 2
	if qp.Model != "b" || qp.Host != "http://h" || p.Model != "a" || p.Defaults["seed"] != 1 {
		t.Errorf("WithModel: %+v / %+v", qp, p)
	}
	if _, err := p.WithModel(" "); err == nil {
		t.Error("empty model must error")
	}
}
