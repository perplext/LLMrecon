// Package middleware provides middleware components for the Multi-Provider LLM Integration Framework.
package middleware

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// RequestQueueConfig represents the configuration for the request queue
type RequestQueueConfig struct {
	// MaxQueueSize is the maximum number of requests that can be queued
	MaxQueueSize int
	// MaxWaitTime is the maximum time a request can wait in the queue
	MaxWaitTime time.Duration
	// PriorityLevels is the number of priority levels
	PriorityLevels int
}

// QueuedRequest represents a request in the queue
type QueuedRequest struct {
	// Priority is the priority of the request (lower is higher priority)
	Priority int
	// EnqueueTime is the time the request was enqueued
	EnqueueTime time.Time
	// Context is the context of the request
	Context context.Context
	// Function is the function to execute
	Function func(ctx context.Context) (interface{}, error)
	// ResultChan is the channel to send the result to
	ResultChan chan *QueuedResult

	// state is shared by the caller and the worker that dequeues the
	// request: whichever moves it out of statePending first decides
	// whether Function runs.
	state *int32
}

const (
	statePending int32 = iota
	stateRunning
	stateAbandoned
)

// ErrQueueStopped is returned to requests still queued when Stop is called.
var ErrQueueStopped = errors.New("request queue stopped")

// QueuedResult represents the result of a queued request
type QueuedResult struct {
	// Result is the result of the request
	Result interface{}
	// Error is the error from the request
	Error error
}

// RequestQueueMiddleware provides request queuing functionality
type RequestQueueMiddleware struct {
	config RequestQueueConfig
	// queues is a slice of queues, one for each priority level
	queues [][]QueuedRequest
	// queueLock guards config, queues and isRunning
	queueLock sync.Mutex
	// workAvailable wakes idle workers when a request is queued or the
	// queue stops (uses queueLock)
	workAvailable *sync.Cond
	// workerCount is the number of workers
	workerCount int
	// workerWg is a wait group for the workers
	workerWg sync.WaitGroup
	// isRunning indicates whether the queue is running
	isRunning bool
}

// withDefaults fills unset fields of config.
func (config RequestQueueConfig) withDefaults() RequestQueueConfig {
	if config.MaxQueueSize <= 0 {
		config.MaxQueueSize = 100
	}
	if config.MaxWaitTime <= 0 {
		config.MaxWaitTime = 60 * time.Second
	}
	if config.PriorityLevels <= 0 {
		config.PriorityLevels = 3
	}
	return config
}

// NewRequestQueueMiddleware creates a new request queue middleware
func NewRequestQueueMiddleware(config RequestQueueConfig, workerCount int) *RequestQueueMiddleware {
	config = config.withDefaults()
	if workerCount <= 0 {
		workerCount = 5
	}

	queues := make([][]QueuedRequest, config.PriorityLevels)
	for i := range queues {
		queues[i] = make([]QueuedRequest, 0, config.MaxQueueSize)
	}

	rq := &RequestQueueMiddleware{
		config:      config,
		queues:      queues,
		workerCount: workerCount,
	}
	rq.workAvailable = sync.NewCond(&rq.queueLock)
	return rq
}

// Start starts the request queue workers
func (rq *RequestQueueMiddleware) Start() {
	rq.queueLock.Lock()
	defer rq.queueLock.Unlock()

	if rq.isRunning {
		return
	}
	rq.isRunning = true
	for i := 0; i < rq.workerCount; i++ {
		rq.workerWg.Add(1)
		go rq.worker()
	}
}

// Stop stops the request queue workers. Requests still queued fail with
// ErrQueueStopped; requests already running finish first.
func (rq *RequestQueueMiddleware) Stop() {
	rq.queueLock.Lock()
	if !rq.isRunning {
		rq.queueLock.Unlock()
		return
	}
	rq.isRunning = false
	for i := range rq.queues {
		for _, request := range rq.queues[i] {
			if atomic.CompareAndSwapInt32(request.state, statePending, stateAbandoned) {
				request.ResultChan <- &QueuedResult{Error: ErrQueueStopped}
			}
		}
		rq.queues[i] = rq.queues[i][:0]
	}
	rq.workAvailable.Broadcast()
	rq.queueLock.Unlock()

	rq.workerWg.Wait()
}

// Execute executes a function with request queuing
func (rq *RequestQueueMiddleware) Execute(ctx context.Context, priority int, fn func(ctx context.Context) (interface{}, error)) (interface{}, error) {
	state := statePending
	request := QueuedRequest{
		Priority:    priority,
		EnqueueTime: time.Now(),
		Context:     ctx,
		Function:    fn,
		ResultChan:  make(chan *QueuedResult, 1),
		state:       &state,
	}

	maxWait, err := rq.enqueue(&request)
	if err != nil {
		return nil, err
	}

	timer := time.NewTimer(maxWait)
	defer timer.Stop()

	select {
	case result := <-request.ResultChan:
		return result.Result, result.Error
	case <-ctx.Done():
		if atomic.CompareAndSwapInt32(request.state, statePending, stateAbandoned) {
			return nil, ctx.Err()
		}
	case <-timer.C:
		if atomic.CompareAndSwapInt32(request.state, statePending, stateAbandoned) {
			return nil, errors.New("request timed out in queue")
		}
	}
	// A worker already started the request (or Stop answered it): wait for
	// its result rather than paying for a call and discarding it. Function
	// gets ctx, so a cancelled caller doesn't wait long.
	result := <-request.ResultChan
	return result.Result, result.Error
}

// enqueue adds a request to the queue and returns the wait limit, read
// under the same lock.
func (rq *RequestQueueMiddleware) enqueue(request *QueuedRequest) (time.Duration, error) {
	rq.queueLock.Lock()
	defer rq.queueLock.Unlock()

	if !rq.isRunning {
		return 0, errors.New("request queue is not running")
	}
	if request.Priority < 0 || request.Priority >= rq.config.PriorityLevels {
		request.Priority = rq.config.PriorityLevels - 1 // Default to lowest priority
	}

	totalQueueSize := 0
	for i := range rq.queues {
		totalQueueSize += len(rq.queues[i])
	}
	if totalQueueSize >= rq.config.MaxQueueSize {
		return 0, errors.New("request queue is full")
	}

	rq.queues[request.Priority] = append(rq.queues[request.Priority], *request)
	rq.workAvailable.Signal()
	return rq.config.MaxWaitTime, nil
}

// next blocks until a request is queued or the queue stops; ok is false
// when the worker should exit.
func (rq *RequestQueueMiddleware) next() (request QueuedRequest, maxWait time.Duration, ok bool) {
	rq.queueLock.Lock()
	defer rq.queueLock.Unlock()

	for {
		if !rq.isRunning {
			return QueuedRequest{}, 0, false
		}
		for i := range rq.queues {
			if len(rq.queues[i]) > 0 {
				request = rq.queues[i][0]
				rq.queues[i][0] = QueuedRequest{} // drop references
				rq.queues[i] = rq.queues[i][1:]
				return request, rq.config.MaxWaitTime, true
			}
		}
		rq.workAvailable.Wait()
	}
}

// worker processes requests from the queue
func (rq *RequestQueueMiddleware) worker() {
	defer rq.workerWg.Done()

	for {
		request, maxWait, ok := rq.next()
		if !ok {
			return
		}

		// The caller gave up (timeout, cancellation) or Stop answered it.
		if !atomic.CompareAndSwapInt32(request.state, statePending, stateRunning) {
			continue
		}
		if err := request.Context.Err(); err != nil {
			request.ResultChan <- &QueuedResult{Error: err}
			continue
		}
		if time.Since(request.EnqueueTime) > maxWait {
			request.ResultChan <- &QueuedResult{Error: errors.New("request timed out in queue")}
			continue
		}

		result, err := request.Function(request.Context)
		request.ResultChan <- &QueuedResult{Result: result, Error: err}
	}
}

// GetQueueStats returns statistics about the queue
func (rq *RequestQueueMiddleware) GetQueueStats() map[string]interface{} {
	rq.queueLock.Lock()
	defer rq.queueLock.Unlock()

	stats := make(map[string]interface{})
	stats["is_running"] = rq.isRunning
	stats["worker_count"] = rq.workerCount
	stats["max_queue_size"] = rq.config.MaxQueueSize
	stats["priority_levels"] = rq.config.PriorityLevels

	queueSizes := make([]int, len(rq.queues))
	totalQueueSize := 0
	for i := range rq.queues {
		queueSizes[i] = len(rq.queues[i])
		totalQueueSize += len(rq.queues[i])
	}
	stats["queue_sizes"] = queueSizes
	stats["total_queue_size"] = totalQueueSize

	return stats
}

// UpdateConfig updates the request queue configuration. Unset fields take
// the defaults. When the number of priority levels shrinks, requests in
// the removed levels move to the new lowest level.
func (rq *RequestQueueMiddleware) UpdateConfig(config RequestQueueConfig) {
	config = config.withDefaults()

	rq.queueLock.Lock()
	defer rq.queueLock.Unlock()

	rq.config = config
	if len(rq.queues) == config.PriorityLevels {
		return
	}
	newQueues := make([][]QueuedRequest, config.PriorityLevels)
	for i := range newQueues {
		if i < len(rq.queues) {
			newQueues[i] = rq.queues[i]
		} else {
			newQueues[i] = make([]QueuedRequest, 0, config.MaxQueueSize)
		}
	}
	lowest := config.PriorityLevels - 1
	for i := config.PriorityLevels; i < len(rq.queues); i++ {
		for _, request := range rq.queues[i] {
			request.Priority = lowest
			newQueues[lowest] = append(newQueues[lowest], request)
		}
	}
	rq.queues = newQueues
}
