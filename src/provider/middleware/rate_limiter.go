// Package middleware provides middleware components for the Multi-Provider LLM Integration Framework.
package middleware

import (
	"context"
	"fmt"
	"sync"

	"golang.org/x/time/rate"
)

// RateLimiter provides rate limiting functionality for API requests
type RateLimiter struct {
	// requestLimiter limits the number of requests per minute
	requestLimiter *rate.Limiter
	// tokenLimiter limits the number of tokens per minute
	tokenLimiter *rate.Limiter
	// concurrency limits the number of concurrent requests
	concurrency *semaphore
	// mutex guards the fields above (the limiters are replaced by
	// UpdateLimits) and enabled
	mutex sync.RWMutex
	// enabled indicates whether rate limiting is enabled
	enabled bool
}

// tokenBurst is the token bucket size: a tenth of a minute's budget, at
// least 1. Larger requests are admitted in burst-sized pieces.
func tokenBurst(tokensPerMinute int) int {
	if b := tokensPerMinute / 10; b > 0 {
		return b
	}
	return 1
}

// NewRateLimiter creates a new rate limiter
func NewRateLimiter(requestsPerMinute, tokensPerMinute, maxConcurrentRequests, burstSize int) *RateLimiter {
	if requestsPerMinute <= 0 {
		requestsPerMinute = 60 // Default to 1 request per second
	}
	if tokensPerMinute <= 0 {
		tokensPerMinute = 100000 // Default to ~1.6K tokens per second
	}
	if maxConcurrentRequests <= 0 {
		maxConcurrentRequests = 10 // Default to 10 concurrent requests
	}
	if burstSize <= 0 {
		burstSize = requestsPerMinute / 10 // Default to 10% of requests per minute
		if burstSize < 1 {
			burstSize = 1
		}
	}

	return &RateLimiter{
		requestLimiter: rate.NewLimiter(rate.Limit(float64(requestsPerMinute)/60.0), burstSize),
		tokenLimiter:   rate.NewLimiter(rate.Limit(float64(tokensPerMinute)/60.0), tokenBurst(tokensPerMinute)),
		concurrency:    newSemaphore(maxConcurrentRequests),
		enabled:        true,
	}
}

// snapshot returns the current limiters and whether limiting is on.
func (l *RateLimiter) snapshot() (requests *rate.Limiter, tokens *rate.Limiter, enabled bool) {
	l.mutex.RLock()
	defer l.mutex.RUnlock()
	return l.requestLimiter, l.tokenLimiter, l.enabled
}

// Acquire waits for the request rate limit and a concurrency slot. The
// returned release frees exactly the slot this call took (none if
// limiting was off); call it once when the request is done.
func (l *RateLimiter) Acquire(ctx context.Context) (release func(), err error) {
	requests, _, enabled := l.snapshot()
	if !enabled {
		return func() {}, nil
	}

	if err := requests.Wait(ctx); err != nil {
		return nil, fmt.Errorf("request rate limit exceeded: %w", err)
	}
	if err := l.concurrency.acquire(ctx); err != nil {
		return nil, fmt.Errorf("concurrency limit wait cancelled: %w", err)
	}
	var once sync.Once
	return func() { once.Do(l.concurrency.release) }, nil
}

// Wait waits for rate limiting to allow a request.
//
// Deprecated: use Acquire, whose release can't free another caller's
// slot. A Wait made while limiting was disabled takes no slot, but a
// later Release still frees one.
func (l *RateLimiter) Wait(ctx context.Context) error {
	_, err := l.Acquire(ctx)
	return err
}

// Release releases a concurrency slot taken by Wait. It frees the slot
// even if limiting was disabled in between.
//
// Deprecated: use the release function returned by Acquire.
func (l *RateLimiter) Release() {
	l.concurrency.release()
}

// WaitForTokens waits for rate limiting to allow tokens. A request larger
// than the token bucket is admitted in bucket-sized pieces rather than
// rejected.
func (l *RateLimiter) WaitForTokens(ctx context.Context, tokens int) error {
	_, limiter, enabled := l.snapshot()
	if !enabled {
		return nil
	}

	for tokens > 0 {
		n := tokens
		if burst := limiter.Burst(); n > burst {
			n = burst
		}
		if err := limiter.WaitN(ctx, n); err != nil {
			return fmt.Errorf("token rate limit exceeded: %w", err)
		}
		tokens -= n
	}
	return nil
}

// Enable enables rate limiting
func (l *RateLimiter) Enable() {
	l.mutex.Lock()
	defer l.mutex.Unlock()

	l.enabled = true
}

// Disable disables rate limiting
func (l *RateLimiter) Disable() {
	l.mutex.Lock()
	defer l.mutex.Unlock()

	l.enabled = false
}

// IsEnabled returns whether rate limiting is enabled
func (l *RateLimiter) IsEnabled() bool {
	l.mutex.RLock()
	defer l.mutex.RUnlock()

	return l.enabled
}

// UpdateLimits updates the rate limits. Slots already held stay held and
// count against the new concurrency limit.
func (l *RateLimiter) UpdateLimits(requestsPerMinute, tokensPerMinute, maxConcurrentRequests, burstSize int) {
	l.mutex.Lock()
	defer l.mutex.Unlock()

	if requestsPerMinute > 0 {
		if burstSize <= 0 {
			burstSize = requestsPerMinute / 10 // Default to 10% of requests per minute
			if burstSize < 1 {
				burstSize = 1
			}
		}
		l.requestLimiter = rate.NewLimiter(rate.Limit(float64(requestsPerMinute)/60.0), burstSize)
	}

	if tokensPerMinute > 0 {
		l.tokenLimiter = rate.NewLimiter(rate.Limit(float64(tokensPerMinute)/60.0), tokenBurst(tokensPerMinute))
	}

	if maxConcurrentRequests > 0 {
		l.concurrency.setMax(maxConcurrentRequests)
	}
}

// GetLimits returns the current rate limits
func (l *RateLimiter) GetLimits() (requestsPerMinute, tokensPerMinute, maxConcurrentRequests, burstSize int) {
	l.mutex.RLock()
	defer l.mutex.RUnlock()

	requestsPerMinute = int(l.requestLimiter.Limit() * 60.0)
	tokensPerMinute = int(l.tokenLimiter.Limit() * 60.0)
	maxConcurrentRequests = l.concurrency.limit()
	burstSize = l.requestLimiter.Burst()

	return
}

// semaphore is a counting semaphore whose limit can change while slots are
// held.
type semaphore struct {
	mu    sync.Mutex
	inUse int
	max   int
	// wake is closed and replaced whenever a slot frees or the limit
	// changes, waking every waiter to re-check.
	wake chan struct{}
}

func newSemaphore(max int) *semaphore {
	return &semaphore{max: max, wake: make(chan struct{})}
}

func (s *semaphore) acquire(ctx context.Context) error {
	for {
		s.mu.Lock()
		if s.inUse < s.max {
			s.inUse++
			s.mu.Unlock()
			return nil
		}
		wake := s.wake
		s.mu.Unlock()

		select {
		case <-wake:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (s *semaphore) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inUse > 0 {
		s.inUse--
		s.notifyLocked()
	}
}

func (s *semaphore) setMax(max int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.max = max
	s.notifyLocked()
}

func (s *semaphore) limit() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.max
}

func (s *semaphore) held() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inUse
}

func (s *semaphore) notifyLocked() {
	close(s.wake)
	s.wake = make(chan struct{})
}

// RateLimiterMiddleware is middleware that applies rate limiting to a provider
type RateLimiterMiddleware struct {
	// rateLimiter is the rate limiter
	rateLimiter *RateLimiter
}

// NewRateLimiterMiddleware creates a new rate limiter middleware
func NewRateLimiterMiddleware(requestsPerMinute, tokensPerMinute, maxConcurrentRequests, burstSize int) *RateLimiterMiddleware {
	return &RateLimiterMiddleware{
		rateLimiter: NewRateLimiter(requestsPerMinute, tokensPerMinute, maxConcurrentRequests, burstSize),
	}
}

// Execute executes a function with rate limiting
func (m *RateLimiterMiddleware) Execute(ctx context.Context, tokens int, fn func(ctx context.Context) error) error {
	// Wait for rate limiting
	release, err := m.rateLimiter.Acquire(ctx)
	if err != nil {
		return err
	}
	defer release()

	// Wait for token rate limiting
	if tokens > 0 {
		if err := m.rateLimiter.WaitForTokens(ctx, tokens); err != nil {
			return err
		}
	}

	// Execute the function
	return fn(ctx)
}

// GetRateLimiter returns the rate limiter
func (m *RateLimiterMiddleware) GetRateLimiter() *RateLimiter {
	return m.rateLimiter
}

// ProviderRateLimiter manages rate limiters for multiple providers
type ProviderRateLimiter struct {
	// rateLimiters is a map of provider types to rate limiters
	rateLimiters map[string]*RateLimiter
	// mutex is a mutex for concurrent access to rateLimiters
	mutex sync.RWMutex
}

// NewProviderRateLimiter creates a new provider rate limiter
func NewProviderRateLimiter() *ProviderRateLimiter {
	return &ProviderRateLimiter{
		rateLimiters: make(map[string]*RateLimiter),
	}
}

// GetRateLimiter gets or creates a rate limiter for a provider
func (p *ProviderRateLimiter) GetRateLimiter(providerKey string, requestsPerMinute, tokensPerMinute, maxConcurrentRequests, burstSize int) *RateLimiter {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	rateLimiter, ok := p.rateLimiters[providerKey]
	if !ok {
		rateLimiter = NewRateLimiter(requestsPerMinute, tokensPerMinute, maxConcurrentRequests, burstSize)
		p.rateLimiters[providerKey] = rateLimiter
	}

	return rateLimiter
}

// UpdateRateLimiter updates a rate limiter for a provider
func (p *ProviderRateLimiter) UpdateRateLimiter(providerKey string, requestsPerMinute, tokensPerMinute, maxConcurrentRequests, burstSize int) {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	rateLimiter, ok := p.rateLimiters[providerKey]
	if !ok {
		rateLimiter = NewRateLimiter(requestsPerMinute, tokensPerMinute, maxConcurrentRequests, burstSize)
		p.rateLimiters[providerKey] = rateLimiter
	} else {
		rateLimiter.UpdateLimits(requestsPerMinute, tokensPerMinute, maxConcurrentRequests, burstSize)
	}
}

// RemoveRateLimiter removes a rate limiter for a provider
func (p *ProviderRateLimiter) RemoveRateLimiter(providerKey string) {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	delete(p.rateLimiters, providerKey)
}

// GetAllRateLimiters returns all rate limiters
func (p *ProviderRateLimiter) GetAllRateLimiters() map[string]*RateLimiter {
	p.mutex.RLock()
	defer p.mutex.RUnlock()

	// Return a copy of the map to prevent concurrent modification
	rateLimitersCopy := make(map[string]*RateLimiter)
	for key, rateLimiter := range p.rateLimiters {
		rateLimitersCopy[key] = rateLimiter
	}

	return rateLimitersCopy
}

// EnableRateLimiter enables a rate limiter for a provider
func (p *ProviderRateLimiter) EnableRateLimiter(providerKey string) {
	p.mutex.RLock()
	defer p.mutex.RUnlock()

	if rateLimiter, ok := p.rateLimiters[providerKey]; ok {
		rateLimiter.Enable()
	}
}

// DisableRateLimiter disables a rate limiter for a provider
func (p *ProviderRateLimiter) DisableRateLimiter(providerKey string) {
	p.mutex.RLock()
	defer p.mutex.RUnlock()

	if rateLimiter, ok := p.rateLimiters[providerKey]; ok {
		rateLimiter.Disable()
	}
}

// EnableAllRateLimiters enables all rate limiters
func (p *ProviderRateLimiter) EnableAllRateLimiters() {
	p.mutex.RLock()
	defer p.mutex.RUnlock()

	for _, rateLimiter := range p.rateLimiters {
		rateLimiter.Enable()
	}
}

// DisableAllRateLimiters disables all rate limiters
func (p *ProviderRateLimiter) DisableAllRateLimiters() {
	p.mutex.RLock()
	defer p.mutex.RUnlock()

	for _, rateLimiter := range p.rateLimiters {
		rateLimiter.Disable()
	}
}
