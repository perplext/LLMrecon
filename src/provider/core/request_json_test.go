package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func marshalReq(t *testing.T, r ChatCompletionRequest) string {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestChatCompletionRequest_TemperatureAndSeed(t *testing.T) {
	seed := int64(7)
	cases := []struct {
		name string
		req  ChatCompletionRequest
		want []string
		not  []string
	}{
		{"unset", ChatCompletionRequest{Model: "m"}, nil, []string{"temperature", "seed", "TemperatureSet"}},
		{"explicit zero", ChatCompletionRequest{Model: "m", TemperatureSet: true}, []string{`"temperature":0`}, []string{"TemperatureSet"}},
		{"non-zero without flag", ChatCompletionRequest{Model: "m", Temperature: 0.7}, []string{`"temperature":0.7`}, nil},
		{"seed", ChatCompletionRequest{Model: "m", Seed: &seed}, []string{`"seed":7`}, []string{"temperature"}},
	}
	for _, c := range cases {
		got := marshalReq(t, c.req)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %s missing %s", c.name, got, w)
			}
		}
		for _, n := range c.not {
			if strings.Contains(got, n) {
				t.Errorf("%s: %s should not contain %s", c.name, got, n)
			}
		}
		if strings.Count(got, `"temperature"`) > 1 {
			t.Errorf("%s: temperature emitted twice: %s", c.name, got)
		}
	}
	// Pointer marshaling goes through the same method.
	p := &ChatCompletionRequest{TemperatureSet: true}
	if b, _ := json.Marshal(p); !strings.Contains(string(b), `"temperature":0`) {
		t.Errorf("pointer: %s", b)
	}
}
