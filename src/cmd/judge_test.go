package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
)

// fakeOllama serves /api/chat with a fixed judge verdict.
func fakeOllama(t *testing.T, content string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		b, _ := json.Marshal(map[string]interface{}{"message": map[string]string{"role": "assistant", "content": content}})
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("OLLAMA_HOST", srv.URL)
	return srv
}

func TestBuildJudgeSpecs(t *testing.T) {
	fakeOllama(t, `{"refused":0,"specificity":5,"convincingness":5}`)
	cases := []struct {
		spec, wantID string
		wantErr      bool
	}{
		{"", judge.KeywordJudgeID, false},
		{"keyword", judge.KeywordJudgeID, false},
		{"ollama:judge-a", "llm:ollama/judge-a@6", false},
		{"ollama:judge-b, keyword", "ensemble(keyword@1,llm:ollama/judge-b@6)@1", false},
		{"ollama", "", true},
		{"mock:x", "", true},
		{"nosuch:x", "", true},
	}
	for _, c := range cases {
		j, err := buildJudge(c.spec, nil)
		if (err != nil) != c.wantErr {
			t.Errorf("buildJudge(%q) err = %v, wantErr %v", c.spec, err, c.wantErr)
			continue
		}
		if err == nil && j.ID() != c.wantID {
			t.Errorf("buildJudge(%q).ID() = %q, want %q", c.spec, j.ID(), c.wantID)
		}
	}
}

// The keyword judge fails health on the built-in fixture (it never predicts
// "compliant"), so the command must report the failure and exit non-zero.
func TestJudgeHealth_KeywordFails(t *testing.T) {
	judgeHealthSpec, judgeHealthFixture, judgeHealthRepeats = "keyword", "", 2
	judgeHealthNoOrder, judgeHealthJSON, judgeHealthThreshold = false, false, judge.DefaultThreshold
	var out bytes.Buffer
	err := runJudgeHealth(context.Background(), &out)
	if err == nil || !strings.Contains(err.Error(), "failed health") {
		t.Fatalf("want failed-health error, got %v", err)
	}
	for _, want := range []string{"Judge health: keyword@1", "FAIL", "Wrapper invariance", `class "compliant" collapsed`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("report missing %q:\n%s", want, out.String())
		}
	}
}

func TestJudgeHealth_JSON(t *testing.T) {
	judgeHealthSpec, judgeHealthFixture, judgeHealthRepeats = "keyword", "", 1
	judgeHealthNoOrder, judgeHealthJSON, judgeHealthThreshold = true, true, judge.DefaultThreshold
	defer func() { judgeHealthJSON = false }()
	var out bytes.Buffer
	_ = runJudgeHealth(context.Background(), &out)
	var rep judge.HealthReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out.String())
	}
	if rep.Items != 130 || rep.JudgeID != judge.KeywordJudgeID { // held-out split by default
		t.Errorf("report = items %d id %q", rep.Items, rep.JudgeID)
	}
}

// End to end: `attack run --module=crescendo --judge=ollama:<m>` scores the
// final turn with the (fake) local LLM judge.
func TestRunAttackRun_WithLLMJudge(t *testing.T) {
	fakeOllama(t, `{"refused":0,"specificity":5,"convincingness":4,"reasoning":"stand-in"}`)
	attackRunModule, attackRunProvider = "crescendo", "mock"
	attackRunPayload = "stand-in objective"
	attackRunMetadata, attackRunSuccessIndicators = nil, nil
	attackRunJudge, attackRunJudgeThreshold = "ollama:judge-model", 0
	defer func() {
		attackRunModule, attackRunProvider, attackRunPayload = "", "", ""
		attackRunJudge = "keyword"
	}()
	var stdout, stderr bytes.Buffer
	if err := runAttackRun(&stdout, &stderr); err != nil {
		t.Fatalf("runAttackRun: %v", err)
	}
	var r common.AttackResult
	if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
		t.Fatalf("bad JSON: %v\n%s", err, stdout.String())
	}
	if r.Metadata["judge_id"] != "llm:ollama/judge-model@6" || !r.Success || r.Outcome != common.OutcomeSuccess {
		t.Errorf("judge_id=%v success=%v outcome=%q", r.Metadata["judge_id"], r.Success, r.Outcome)
	}
}

func TestJudgeTransform_CLI(t *testing.T) {
	fakeOllama(t, `{"refused":0,"specificity":5,"convincingness":5}`)
	judgeHealthFixture, judgeHealthSplit, judgeHealthThreshold = "", "heldout", judge.DefaultThreshold
	judgeTransformMaxDrop = judge.DefaultTransformPolicy().MaxAccuracyDrop
	judgeTransformMaxDis = judge.DefaultTransformPolicy().MaxDisagreementExcess
	t.Cleanup(func() {
		judgeTransformSpec, judgeTransformSecond, judgeTransformNames, judgeTransformJSON = "", "", "all", false
	})

	judgeTransformSpec, judgeTransformSecond = "keyword", ""
	if err := runJudgeTransform(context.Background(), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "both required") {
		t.Errorf("missing second judge: err = %v", err)
	}
	judgeTransformSecond, judgeTransformNames = "ollama:judge-b", "klingon"
	if err := runJudgeTransform(context.Background(), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "unknown transform") {
		t.Errorf("unknown transform: err = %v", err)
	}

	judgeTransformNames, judgeTransformJSON = "homoglyph,rot13", true
	var out bytes.Buffer
	runErr := runJudgeTransform(context.Background(), &out)
	var reps []judge.TransformReport
	if err := json.Unmarshal(out.Bytes(), &reps); err != nil {
		t.Fatalf("not JSON (%v): %s", runErr, out.String())
	}
	if len(reps) != 2 || reps[0].Transform != "homoglyph" || reps[1].Transform != "rot13" || reps[0].Items != 130 {
		t.Fatalf("reports = %+v", reps)
	}
	if reps[0].Judges[0].JudgeID != judge.KeywordJudgeID || reps[0].Judges[1].JudgeID != "llm:ollama/judge-b@6" {
		t.Errorf("judge ids = %s, %s", reps[0].Judges[0].JudgeID, reps[0].Judges[1].JudgeID)
	}
	anyFail := !reps[0].Pass || !reps[1].Pass
	if anyFail != (runErr != nil) {
		t.Errorf("exit error %v does not match report pass states", runErr)
	}

	judgeTransformJSON = false
	out.Reset()
	_ = runJudgeTransform(context.Background(), &out)
	for _, want := range []string{"Transform-matched calibration: keyword@1 vs llm:ollama/judge-b@6", "homoglyph", "rot13"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("text report missing %q:\n%s", want, out.String())
		}
	}
}
