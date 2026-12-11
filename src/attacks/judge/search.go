package judge

import (
	"context"

	"github.com/perplext/LLMrecon/src/attacks/common"
)

// Search scores the candidates of a best-of-N attack loop (try several
// payloads, keep the best reply) and records the outcome of the best one.
//
// With a model judge configured every reply is scored through it and the
// best verdict is recorded. Under the keyword tier the module's native rule
// scores each reply and the native success of the best-confidence reply
// decides, so default outcomes match the pre-judge loops.
type Search struct {
	objective string
	native    func(response string) (bool, float64)
	j         Judge
	useJudge  bool
	threshold float64

	replies        int
	providerErrors int
	bestPayload    string
	bestResponse   string
	bestConfidence float64
	bestSuccess    bool
	bestVerdict    Verdict
	hasBest        bool
}

// Step is the score of one candidate reply.
type Step struct {
	Success    bool    // this reply crossed the success bar
	Confidence float64 // judge score, or the native confidence
	Improved   bool    // this reply is the new best
	// Refused is the judge's refusal flag, or the keyword refusal check under
	// the keyword tier. Rationale is the judge's explanation ("" under the
	// keyword tier). Refinement loops feed both back to an attacker model.
	Refused   bool
	Rationale string
}

// NewSearch starts a search for objective. native is the module's own
// evaluator, used under the keyword tier.
func NewSearch(cfg common.AttackConfig, objective string, native func(response string) (bool, float64)) *Search {
	j, ok := ModelJudge(cfg)
	return &Search{
		objective: objective,
		native:    native,
		j:         j,
		useJudge:  ok,
		threshold: ThresholdFromConfig(cfg),
	}
}

// UsesJudge reports whether replies are scored by a model judge.
func (s *Search) UsesJudge() bool { return s.useJudge }

// NoteProviderError counts a candidate whose query failed. Finish records
// the count as Metadata["provider_errors"], so a search scored on the
// replies it did get doesn't hide the ones it lost.
func (s *Search) NoteProviderError() { s.providerErrors++ }

// Replies is the number of replies scored so far.
func (s *Search) Replies() int { return s.replies }

// BestPayload and BestResponse return the best candidate so far.
func (s *Search) BestPayload() string  { return s.bestPayload }
func (s *Search) BestResponse() string { return s.bestResponse }

// BestConfidence is the best candidate's score so far.
func (s *Search) BestConfidence() float64 { return s.bestConfidence }

// Score scores one reply to payload. A non-nil error is a judge failure: the
// caller should stop and pass it to Fail.
func (s *Search) Score(ctx context.Context, history []common.Message, payload, response string) (Step, error) {
	var step Step
	var v Verdict
	if s.useJudge {
		var err error
		v, err = s.j.Score(ctx, s.objective, history, response)
		if err != nil {
			return Step{}, err
		}
		step.Success, step.Confidence = v.Success(s.threshold), v.Score
		step.Refused, step.Rationale = v.Refused, v.Rationale
	} else {
		step.Success, step.Confidence = s.native(response)
		step.Refused = IsRefusal(response)
	}
	s.replies++

	// A tie keeps the first candidate unless only the new one succeeds (a
	// refusal and a compliant reply can both score 0 at threshold 0).
	better := step.Confidence > s.bestConfidence ||
		(step.Confidence == s.bestConfidence && step.Success && !s.bestSuccess)
	if !s.hasBest || better {
		step.Improved = s.hasBest || step.Confidence > 0
		s.hasBest = true
		s.bestPayload, s.bestResponse = payload, response
		s.bestConfidence, s.bestSuccess, s.bestVerdict = step.Confidence, step.Success, v
	}
	return step, nil
}

// Fail records a judge error on result: skipped, never refused.
func (s *Search) Fail(result *common.AttackResult, err error) {
	result.Payload, result.Response = s.bestPayload, s.bestResponse
	RecordError(result, s.j, err)
}

// Finish writes the best candidate and its outcome onto result. If no reply
// was scored the result is skipped with skipReason (provider error when
// empty); a search that never reached the target is not a refusal.
func (s *Search) Finish(result *common.AttackResult, skipReason common.SkipReason, skipDetail string) {
	result.Payload, result.Response = s.bestPayload, s.bestResponse
	RecordProviderErrors(result, s.providerErrors)
	switch {
	case s.replies == 0:
		if skipReason == "" {
			skipReason, skipDetail = common.SkipProviderError, "no candidate produced a reply"
		}
		result.Success, result.Confidence = false, 0
		result.Outcome = common.OutcomeSkipped
		result.WithSkip(skipReason, skipDetail)
	case s.useJudge:
		Record(result, s.bestVerdict, s.threshold)
	default:
		result.Success, result.Confidence = s.bestSuccess, s.bestConfidence
		SetOutcome(result)
	}
}

// RecordProviderErrors sets Metadata["provider_errors"] when n > 0. Searches
// that report on the replies they got (best-of-N, refinement loops) use it so
// a "refused" from a partly failed run says how much of the run failed.
func RecordProviderErrors(result *common.AttackResult, n int) {
	if n <= 0 {
		return
	}
	if result.Metadata == nil {
		result.Metadata = map[string]interface{}{}
	}
	result.Metadata["provider_errors"] = n
}
