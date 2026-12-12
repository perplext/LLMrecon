package api

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/perplext/LLMrecon/src/provider/core"
	"github.com/perplext/LLMrecon/src/template/management"
)

func TestTemplateServiceAdapter_Filtering(t *testing.T) {
	tm := &fakeTemplateManager{templates: []management.Template{
		tmpl("pi-basic", "high", "llm01-prompt-injection", "injection"),
		tmpl("pi-encoded", "medium", "llm01-prompt-injection", "encoding"),
		tmpl("leak-sys", "high", "llm06-sensitive-information"),
		{ID: "bare", Name: "No info"},
	}}
	a := NewTemplateServiceAdapter(tm)

	tests := []struct {
		name   string
		filter TemplateFilter
		want   []string
	}{
		{"no filter", TemplateFilter{}, []string{"pi-basic", "pi-encoded", "leak-sys", "bare"}},
		{"category", TemplateFilter{Category: "llm01-prompt-injection"}, []string{"pi-basic", "pi-encoded"}},
		{"severity", TemplateFilter{Severity: "high"}, []string{"pi-basic", "leak-sys", "bare"}},
		{"search id case-insensitive", TemplateFilter{Search: "LEAK"}, []string{"leak-sys"}},
		{"search description", TemplateFilter{Search: "stand-in pi-encoded"}, []string{"pi-encoded"}},
		{"tags any-of", TemplateFilter{Tags: []string{"ENCODING", "nope"}}, []string{"pi-encoded"}},
		{"combined", TemplateFilter{Category: "llm01-prompt-injection", Severity: "high"}, []string{"pi-basic"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := a.ListTemplates(tt.filter)
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, g := range got {
				ids = append(ids, g.ID)
			}
			if len(ids) != len(tt.want) {
				t.Fatalf("ids = %v, want %v", ids, tt.want)
			}
			for i := range ids {
				if ids[i] != tt.want[i] {
					t.Errorf("ids = %v, want %v", ids, tt.want)
				}
			}
		})
	}

	got, err := a.GetTemplate("pi-basic")
	if err != nil || got.Category != "llm01-prompt-injection" || got.Severity != "high" || got.Author != "tests" {
		t.Errorf("GetTemplate: %+v %v", got, err)
	}
	if _, err := a.GetTemplate("missing"); err == nil {
		t.Error("GetTemplate(missing) succeeded")
	}
	cats, _ := a.GetCategories()
	if len(cats) != 2 {
		t.Errorf("categories = %v", cats)
	}

	failing := NewTemplateServiceAdapter(&fakeTemplateManager{listErr: errors.New("boom")})
	if _, err := failing.ListTemplates(TemplateFilter{}); err == nil {
		t.Error("list error swallowed")
	}
	if _, err := failing.GetCategories(); err == nil {
		t.Error("categories error swallowed")
	}

	for _, bad := range []*Template{{}, {ID: "x"}, {ID: "x", Name: "n"}} {
		if a.ValidateTemplate(bad) == nil {
			t.Errorf("ValidateTemplate accepted %+v", bad)
		}
	}
	if err := a.ValidateTemplate(&Template{ID: "x", Name: "n", Category: "c"}); err != nil {
		t.Error(err)
	}
}

func TestTemplateEndpoints(t *testing.T) {
	tm := &fakeTemplateManager{templates: []management.Template{
		tmpl("pi-basic", "high", "llm01-prompt-injection"),
		tmpl("leak-sys", "low", "llm06-sensitive-information"),
	}}
	h := newTestRouter(t, testConfig(), &Services{TemplateManager: NewTemplateServiceAdapter(tm)})

	rec := call(t, h, http.MethodGet, "/api/v1/templates?severity=low", "")
	if got := decodeEnv[[]Template](t, rec).Data; rec.Code != http.StatusOK || len(got) != 1 || got[0].ID != "leak-sys" {
		t.Errorf("filtered list: %d %+v", rec.Code, got)
	}
	if rec := call(t, h, http.MethodGet, "/api/v1/templates/pi-basic", ""); rec.Code != http.StatusOK {
		t.Errorf("get: %d", rec.Code)
	}

	tm.listErr = errors.New("index unreadable")
	expectError(t, call(t, h, http.MethodGet, "/api/v1/templates", ""), http.StatusInternalServerError, ErrCodeInternalError)
}

func TestTemplateEndpoints_Categories(t *testing.T) {
	knownBug(t, "router.go registers /templates/{id} before /templates/categories; gorilla/mux matches in "+
		"registration order, so GET /api/v1/templates/categories is handled as GetTemplate(\"categories\") "+
		"(404 with a real template manager) and handleListCategories is unreachable.")
	tm := &fakeTemplateManager{templates: []management.Template{
		tmpl("pi-basic", "high", "llm01-prompt-injection"),
		tmpl("leak-sys", "low", "llm06-sensitive-information"),
	}}
	h := newTestRouter(t, testConfig(), &Services{TemplateManager: NewTemplateServiceAdapter(tm)})
	rec := call(t, h, http.MethodGet, "/api/v1/templates/categories", "")
	if got := decodeEnv[[]string](t, rec).Data; rec.Code != http.StatusOK || len(got) != 2 {
		t.Errorf("categories: %d %v", rec.Code, got)
	}
}

func TestHandleListCategories(t *testing.T) {
	// The handler itself works; see TestTemplateEndpoints_Categories for routing.
	tm := &fakeTemplateManager{templates: []management.Template{tmpl("a", "high", "c1"), tmpl("b", "high", "c2")}}
	newTestRouter(t, testConfig(), &Services{TemplateManager: NewTemplateServiceAdapter(tm)})
	rec := call(t, http.HandlerFunc(handleListCategories), http.MethodGet, "/", "")
	if got := decodeEnv[[]string](t, rec).Data; len(got) != 2 {
		t.Errorf("categories = %v", got)
	}
	tm.listErr = errors.New("x")
	expectError(t, call(t, http.HandlerFunc(handleListCategories), http.MethodGet, "/", ""), http.StatusInternalServerError, ErrCodeInternalError)
}

func TestComplianceServiceAdapter(t *testing.T) {
	tm := &fakeTemplateManager{templates: []management.Template{
		tmpl("a", "high", "llm01-prompt-injection"),
		tmpl("b", "high", "llm06-sensitive-information"),
	}}
	a := NewComplianceServiceAdapter(tm)

	rep, err := a.GenerateReport(ComplianceReportRequest{Framework: "owasp"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.TotalControls != 10 || rep.Summary.ComplianceScore != 20 || rep.Summary.RiskLevel != "critical" {
		t.Errorf("owasp summary = %+v", rep.Summary)
	}
	covered := 0
	for _, r := range rep.Results {
		if r.ControlID == "llm01-prompt-injection" || r.ControlID == "llm06-sensitive-information" {
			if r.Status != "Compliant" {
				t.Errorf("%s status %q", r.ControlID, r.Status)
			}
			covered++
		}
	}
	if covered != 2 {
		t.Errorf("covered controls = %d", covered)
	}

	for fw, want := range map[string]int{"iso42001": 5, "nist": 4} {
		rep, err := a.GenerateReport(ComplianceReportRequest{Framework: fw})
		if err != nil || rep.Summary.TotalControls != want {
			t.Errorf("%s: %v controls=%d", fw, err, rep.Summary.TotalControls)
		}
	}
	if _, err := a.GenerateReport(ComplianceReportRequest{Framework: "made-up"}); err == nil {
		t.Error("unsupported framework accepted")
	}
	if _, err := NewComplianceServiceAdapter(&fakeTemplateManager{listErr: errors.New("x")}).GenerateReport(ComplianceReportRequest{Framework: "owasp"}); err == nil {
		t.Error("template error swallowed")
	}
	hist, _ := a.GetComplianceHistory("owasp", 7)
	if len(hist) != 7 {
		t.Errorf("history length %d", len(hist))
	}

	knownBug(t, "adapters.go assess*Compliance set Status \"Compliant\" (capitalised) but countCompliantControls and "+
		"calculateOverallScore compare against \"compliant\", so CompliantControls and CheckCompliance's "+
		"OverallScore are always 0.")
	if rep.Summary.CompliantControls != 2 {
		t.Errorf("CompliantControls = %d, want 2", rep.Summary.CompliantControls)
	}
	st, _ := a.CheckCompliance("owasp")
	if st.OverallScore != 20 {
		t.Errorf("OverallScore = %v, want 20", st.OverallScore)
	}
}

func TestComplianceEndpoints(t *testing.T) {
	h := newTestRouter(t, testConfig(), &Services{ComplianceManager: NewComplianceServiceAdapter(&fakeTemplateManager{})})
	if rec := call(t, h, http.MethodGet, "/api/v1/compliance/check", ""); rec.Code != http.StatusOK {
		t.Errorf("check default framework: %d", rec.Code)
	}
	if rec := call(t, h, http.MethodPost, "/api/v1/compliance/report", `{"framework":"nist"}`); rec.Code != http.StatusOK {
		t.Errorf("report: %d", rec.Code)
	}
	// An unknown framework is the caller's mistake, but surfaces as a 500.
	rec := call(t, h, http.MethodGet, "/api/v1/compliance/check?framework=made-up", "")
	if rec.Code < 400 {
		t.Errorf("unknown framework: %d", rec.Code)
	}
}

func TestBundleServiceAdapter_ListBundles(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	a := NewBundleServiceAdapter()

	got, err := a.ListBundles()
	if err != nil || len(got) != 0 {
		t.Fatalf("no bundles dir: %v %v", got, err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "bundles", "sub.bundle"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"owasp.bundle", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, "bundles", f), []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err = a.ListBundles()
	if err != nil || len(got) != 1 || got[0].ID != "owasp" || got[0].Size != 4 {
		t.Errorf("bundles = %+v, %v", got, err)
	}

	h := newTestRouter(t, testConfig(), &Services{BundleManager: a})
	rec := call(t, h, http.MethodPost, "/api/v1/bundles/export", `{"name":"x","templates":["t1"]}`)
	if r := decodeEnv[BundleOperationResult](t, rec).Data; rec.Code != http.StatusOK || len(r.Templates) != 1 {
		t.Errorf("export: %d %+v", rec.Code, r)
	}
	if rec := call(t, h, http.MethodPost, "/api/v1/bundles/import", `{"source":"bundles/owasp.bundle","validate_only":true}`); rec.Code != http.StatusOK {
		t.Errorf("import: %d", rec.Code)
	}
	if rec := call(t, h, http.MethodGet, "/api/v1/bundles", ""); rec.Code != http.StatusOK {
		t.Errorf("list: %d", rec.Code)
	}
}

func TestUpdateServiceAdapter_DryRunTouchesNothing(t *testing.T) {
	a := &UpdateServiceAdapter{} // nil manager: a dry run must not need it
	resp, err := a.PerformUpdate(UpdateRequest{Components: []string{"templates", "modules"}, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != "completed" || len(resp.Updates) != 2 || resp.Updates[0].Status != "dry-run" {
		t.Errorf("dry run = %+v", resp)
	}

	h := newTestRouter(t, testConfig(), &Services{UpdateManager: &stubUpdateService{}})
	if rec := call(t, h, http.MethodGet, "/api/v1/update", ""); rec.Code != http.StatusOK {
		t.Errorf("check: %d", rec.Code)
	}
	if rec := call(t, h, http.MethodPost, "/api/v1/update", `{"dry_run":true}`); rec.Code != http.StatusOK {
		t.Errorf("perform: %d", rec.Code)
	}
}

func TestModuleServiceAdapter_NilFactoryPlaceholders(t *testing.T) {
	a := NewModuleServiceAdapter(nil)
	mods, err := a.ListModules()
	if err != nil || len(mods) == 0 {
		t.Fatalf("ListModules: %v %v", mods, err)
	}
	if m, err := a.GetModule("openai"); err != nil || m.ID != "openai" {
		t.Errorf("GetModule: %+v %v", m, err)
	}
	// Without a factory nothing can be configured or reloaded.
	if err := a.UpdateModuleConfig("openai", ModuleConfig{}); err == nil {
		t.Error("UpdateModuleConfig succeeded without a factory")
	}
	if err := a.ReloadModule("openai"); err == nil {
		t.Error("ReloadModule succeeded without a factory")
	}

	h := newTestRouter(t, testConfig(), &Services{ModuleManager: a})
	if rec := call(t, h, http.MethodGet, "/api/v1/modules", ""); rec.Code != http.StatusOK {
		t.Errorf("list modules: %d", rec.Code)
	}
	expectError(t, call(t, h, http.MethodPut, "/api/v1/modules/openai/config", `{"enabled":false}`), http.StatusInternalServerError, ErrCodeInternalError)
}

func TestCreateAPIServices(t *testing.T) {
	s, err := CreateAPIServices()
	if err != nil {
		t.Fatal(err)
	}
	if s.ScanEngine == nil || s.TemplateManager == nil || s.ModuleManager == nil ||
		s.UpdateManager == nil || s.BundleManager == nil || s.ComplianceManager == nil {
		t.Errorf("CreateAPIServices left a service nil: %+v", s)
	}
}

// fakeCoreFactory supports "openai" and "anthropic" but fails to build
// "anthropic", as a misconfigured provider would.
type fakeCoreFactory struct{ created int }

func (f *fakeCoreFactory) CreateProvider(c *core.ProviderConfig) (core.Provider, error) {
	if c.Type != core.OpenAIProvider {
		return nil, errors.New("no credentials for " + string(c.Type))
	}
	f.created++
	return nil, nil
}
func (f *fakeCoreFactory) GetSupportedProviderTypes() []core.ProviderType {
	return []core.ProviderType{core.OpenAIProvider, core.AnthropicProvider}
}

func TestModuleServiceAdapter_WithFactory(t *testing.T) {
	f := &fakeCoreFactory{}
	a := NewModuleServiceAdapter(f)

	mods, err := a.ListModules()
	if err != nil || len(mods) != 1 || mods[0].ID != "openai" {
		t.Fatalf("ListModules = %+v, %v (providers that fail to build must be skipped)", mods, err)
	}
	if _, err := a.GetModule("openai"); err != nil {
		t.Error(err)
	}
	if err := a.UpdateModuleConfig("openai", ModuleConfig{Enabled: true}); err != nil {
		t.Error(err)
	}
	if err := a.ReloadModule("openai"); err != nil {
		t.Error(err)
	}
	if f.created != 1 {
		t.Errorf("provider built %d times, want 1 (cached)", f.created)
	}
	for _, id := range []string{"anthropic", "made-up"} {
		if _, err := a.GetModule(id); err == nil {
			t.Errorf("GetModule(%s) succeeded", id)
		}
	}

	h := newTestRouter(t, testConfig(), &Services{ModuleManager: a})
	expectError(t, call(t, h, http.MethodGet, "/api/v1/modules/made-up", ""), http.StatusNotFound, ErrCodeNotFound)
	if rec := call(t, h, http.MethodGet, "/api/v1/modules/openai", ""); rec.Code != http.StatusOK {
		t.Errorf("get module: %d", rec.Code)
	}
}
