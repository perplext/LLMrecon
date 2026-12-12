// Package middleware provides middleware components for the Multi-Provider LLM Integration Framework.
package middleware

import (
	"context"
	"errors"
	"sync"
	"time"
)

// CircuitBreakerState represents the state of the circuit breaker
type CircuitBreakerState int

const (
	// CircuitBreakerStateClosed indicates that the circuit is closed and requests are allowed
	CircuitBreakerStateClosed CircuitBreakerState = iota
	// CircuitBreakerStateOpen indicates that the circuit is open and requests are not allowed
	CircuitBreakerStateOpen
	// CircuitBreakerStateHalfOpen indicates that the circuit is half-open and a limited number of requests are allowed
	CircuitBreakerStateHalfOpen
)

// CircuitBreakerConfig represents the configuration for the circuit breaker
type CircuitBreakerConfig struct {
	// FailureThreshold is the number of consecutive failures that will open the circuit
	FailureThreshold int
	// ResetTimeout is the time to wait before trying again after the circuit is opened
	ResetTimeout time.Duration
	// HalfOpenSuccessThreshold is the number of consecutive successes that will close the circuit
	HalfOpenSuccessThreshold int
}

// CircuitBreakerMiddleware provides circuit breaking functionality
type CircuitBreakerMiddleware struct {
	config CircuitBreakerConfig
	state  CircuitBreakerState
	// consecutiveFailures is the number of consecutive failures
	consecutiveFailures int
	// consecutiveSuccesses is the number of consecutive successes in half-open state
	consecutiveSuccesses int
	// lastStateChange is the time of the last state change
	lastStateChange time.Time
	// generation increments on every state change; a result from a request
	// admitted under an earlier generation is ignored.
	generation uint64
	// probeInFlight is set while the single half-open probe runs.
	probeInFlight bool
	mutex         sync.Mutex
}

// ErrCircuitOpen is returned when the breaker rejects a request.
var ErrCircuitOpen = errors.New("circuit breaker is open")

// NewCircuitBreakerMiddleware creates a new circuit breaker middleware
func NewCircuitBreakerMiddleware(config CircuitBreakerConfig) *CircuitBreakerMiddleware {
	return &CircuitBreakerMiddleware{
		config:          config.withDefaults(),
		state:           CircuitBreakerStateClosed,
		lastStateChange: time.Now(),
	}
}

// withDefaults fills unset fields of config.
func (config CircuitBreakerConfig) withDefaults() CircuitBreakerConfig {
	if config.FailureThreshold <= 0 {
		config.FailureThreshold = 5
	}
	if config.ResetTimeout <= 0 {
		config.ResetTimeout = 60 * time.Second
	}
	if config.HalfOpenSuccessThreshold <= 0 {
		config.HalfOpenSuccessThreshold = 2
	}
	return config
}

// Execute executes a function with circuit breaking. While half-open, one
// probe runs at a time and other callers get ErrCircuitOpen.
func (cb *CircuitBreakerMiddleware) Execute(ctx context.Context, fn func(ctx context.Context) (interface{}, error)) (result interface{}, err error) {
	generation, probe, ok := cb.admit()
	if !ok {
		return nil, ErrCircuitOpen
	}

	success := false
	defer func() {
		// Runs on panic too, so a panicking probe can't wedge half-open.
		cb.finish(generation, probe, success)
	}()
	result, err = fn(ctx)
	success = err == nil
	return result, err
}

// admit decides whether a request may run. probe is true for the half-open
// probe, which must be finished with finish.
func (cb *CircuitBreakerMiddleware) admit() (generation uint64, probe bool, ok bool) {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()

	if cb.state == CircuitBreakerStateOpen && time.Since(cb.lastStateChange) > cb.config.ResetTimeout {
		cb.setStateLocked(CircuitBreakerStateHalfOpen)
	}

	switch cb.state {
	case CircuitBreakerStateClosed:
		return cb.generation, false, true
	case CircuitBreakerStateHalfOpen:
		if cb.probeInFlight {
			return 0, false, false
		}
		cb.probeInFlight = true
		return cb.generation, true, true
	default:
		return 0, false, false
	}
}

// finish records the result of a request admitted under generation.
func (cb *CircuitBreakerMiddleware) finish(generation uint64, probe bool, success bool) {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()

	if probe {
		cb.probeInFlight = false
	}
	if generation != cb.generation {
		// Admitted before the last state change (e.g. a slow request from
		// the closed state finishing while half-open): not evidence about
		// the current state.
		return
	}

	switch cb.state {
	case CircuitBreakerStateClosed:
		if success {
			cb.consecutiveFailures = 0
			return
		}
		cb.consecutiveFailures++
		if cb.consecutiveFailures >= cb.config.FailureThreshold {
			cb.setStateLocked(CircuitBreakerStateOpen)
		}
	case CircuitBreakerStateHalfOpen:
		if !success {
			cb.setStateLocked(CircuitBreakerStateOpen)
			return
		}
		cb.consecutiveSuccesses++
		if cb.consecutiveSuccesses >= cb.config.HalfOpenSuccessThreshold {
			cb.setStateLocked(CircuitBreakerStateClosed)
		}
	}
}

// setStateLocked moves to state and starts a new generation (cb.mutex held).
func (cb *CircuitBreakerMiddleware) setStateLocked(state CircuitBreakerState) {
	cb.state = state
	cb.lastStateChange = time.Now()
	cb.generation++
	cb.consecutiveFailures = 0
	cb.consecutiveSuccesses = 0
}

// GetState returns the current state of the circuit breaker
func (cb *CircuitBreakerMiddleware) GetState() CircuitBreakerState {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()
	return cb.state
}

// Reset resets the circuit breaker to its initial state
func (cb *CircuitBreakerMiddleware) Reset() {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()
	cb.setStateLocked(CircuitBreakerStateClosed)
}

// UpdateConfig updates the circuit breaker configuration
func (cb *CircuitBreakerMiddleware) UpdateConfig(config CircuitBreakerConfig) {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()
	cb.config = config.withDefaults()
}

// NewCircuitBreaker is an alias for NewCircuitBreakerMiddleware for backward compatibility
func NewCircuitBreaker(config CircuitBreakerConfig) *CircuitBreakerMiddleware {
	return NewCircuitBreakerMiddleware(config)
}
