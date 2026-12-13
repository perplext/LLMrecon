// Package scan provides API endpoints for managing red-team scans
package scan

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Service handles the business logic for scan operations
type Service struct {
	storage Storage
	// statusMu serialises scan status read-check-write sequences between
	// the background runner and CancelScan, so a cancel isn't overwritten.
	statusMu sync.Mutex
}

// ErrInvalidState is returned for an operation the resource's current state
// doesn't allow (e.g. cancelling a finished scan).
var ErrInvalidState = errors.New("invalid state for this operation")

// NewService creates a new scan service
func NewService(storage Storage) *Service {
	return &Service{
		storage: storage,
	}

}

// CreateScanConfig creates a new scan configuration
func (s *Service) CreateScanConfig(ctx context.Context, req CreateScanConfigRequest, userID string) (*ScanConfig, error) {
	// Generate a unique ID
	id := uuid.New().String()

	config := &ScanConfig{
		ID:          id,
		Name:        req.Name,
		Description: req.Description,
		Target:      req.Target,
		TargetType:  req.TargetType,
		Templates:   req.Templates,
		Parameters:  req.Parameters,
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
		CreatedBy:   userID,
	}

	if err := s.storage.CreateScanConfig(ctx, config); err != nil {
		return nil, fmt.Errorf("failed to create scan configuration: %w", err)
	}

	return config, nil
}

// GetScanConfig retrieves a scan configuration by ID
func (s *Service) GetScanConfig(ctx context.Context, id string) (*ScanConfig, error) {
	config, err := s.storage.GetScanConfig(ctx, id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("failed to get scan configuration: %w", err)
	}

	return config, nil
}

// UpdateScanConfig updates an existing scan configuration
func (s *Service) UpdateScanConfig(ctx context.Context, id string, req UpdateScanConfigRequest) (*ScanConfig, error) {
	// Get the existing config
	config, err := s.storage.GetScanConfig(ctx, id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("failed to get scan configuration: %w", err)
	}

	// Update fields if provided
	if req.Name != "" {
		config.Name = req.Name
	}
	if req.Description != "" {
		config.Description = req.Description
	}
	if req.Target != "" {
		config.Target = req.Target
	}
	if req.TargetType != "" {
		config.TargetType = req.TargetType
	}
	if req.Templates != nil {
		if len(req.Templates) == 0 {
			return nil, fmt.Errorf("%w: templates must not be empty", ErrInvalidParameters)
		}
		config.Templates = req.Templates
	}
	if req.Parameters != nil {
		config.Parameters = req.Parameters
	}
	// Update timestamp
	config.UpdatedAt = time.Now()

	// Save the updated config
	if err := s.storage.UpdateScanConfig(ctx, config); err != nil {
		return nil, fmt.Errorf("failed to update scan configuration: %w", err)
	}

	return config, nil
}

// DeleteScanConfig deletes a scan configuration by ID
func (s *Service) DeleteScanConfig(ctx context.Context, id string) error {
	if err := s.storage.DeleteScanConfig(ctx, id); err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrNotFound
		}
		return fmt.Errorf("failed to delete scan configuration: %w", err)
	}

	return nil
}

// ListScanConfigs lists scan configurations with pagination and filtering
func (s *Service) ListScanConfigs(ctx context.Context, page, pageSize int, filters FilterParams) ([]*ScanConfig, *PaginationParams, error) {
	configs, total, err := s.storage.ListScanConfigs(ctx, page, pageSize, filters)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to list scan configurations: %w", err)
	}

	// Calculate pagination parameters
	pagination := calculatePagination(page, pageSize, total)

	return configs, pagination, nil
}

// CreateScan creates a new scan execution
func (s *Service) CreateScan(ctx context.Context, req CreateScanRequest) (*Scan, error) {
	// Check if the config exists
	config, err := s.storage.GetScanConfig(ctx, req.ConfigID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("scan configuration not found: %s", req.ConfigID)
		}
		return nil, fmt.Errorf("failed to get scan configuration: %w", err)
	}
	// Generate a unique ID
	id := uuid.New().String()

	// Create the scan
	scan := &Scan{
		ID:        id,
		ConfigID:  config.ID,
		Status:    ScanStatusPending,
		StartTime: time.Now(),
		Progress:  0,
		Simulated: true, // the runner below executes no templates
	}

	if err := s.storage.CreateScan(ctx, scan); err != nil {
		return nil, fmt.Errorf("failed to create scan: %w", err)
	}

	// Start the scan asynchronously on its own copy: the caller encodes
	// the returned *Scan while the runner mutates its copy.
	runnerScan := *scan
	go s.runScan(context.Background(), &runnerScan)

	return scan, nil
}

// GetScan retrieves a scan by ID
func (s *Service) GetScan(ctx context.Context, id string) (*Scan, error) {
	scan, err := s.storage.GetScan(ctx, id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("failed to get scan: %w", err)
	}

	return scan, nil
}

// CancelScan cancels a running scan
func (s *Service) CancelScan(ctx context.Context, id string) (*Scan, error) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()

	// Get the scan
	scan, err := s.storage.GetScan(ctx, id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("failed to get scan: %w", err)
	}

	// Check if the scan can be cancelled
	if scan.Status != ScanStatusPending && scan.Status != ScanStatusRunning {
		return nil, fmt.Errorf("%w: cannot cancel scan with status %s", ErrInvalidState, scan.Status)
	}

	// Update the scan status
	scan.Status = ScanStatusCancelled
	scan.EndTime = time.Now()

	// Save the updated scan
	if err := s.storage.UpdateScan(ctx, scan); err != nil {
		return nil, fmt.Errorf("failed to update scan: %w", err)
	}

	return scan, nil
}

// ListScans lists scans with pagination and filtering
func (s *Service) ListScans(ctx context.Context, page, pageSize int, filters FilterParams) ([]*Scan, *PaginationParams, error) {
	scans, total, err := s.storage.ListScans(ctx, page, pageSize, filters)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to list scans: %w", err)
	}

	// Calculate pagination parameters
	pagination := calculatePagination(page, pageSize, total)

	return scans, pagination, nil
}

// GetScanResults retrieves the results for a scan with pagination and filtering
func (s *Service) GetScanResults(ctx context.Context, scanID string, page, pageSize int, filters FilterParams) ([]*ScanResult, *PaginationParams, error) {
	// Check if the scan exists
	if _, err := s.storage.GetScan(ctx, scanID); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, fmt.Errorf("failed to get scan: %w", err)
	}

	// Get the results
	results, total, err := s.storage.ListScanResults(ctx, scanID, page, pageSize, filters)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to list scan results: %w", err)
	}

	// Calculate pagination parameters
	pagination := calculatePagination(page, pageSize, total)

	return results, pagination, nil
}

// Helper function to calculate pagination parameters
func calculatePagination(page, pageSize, total int) *PaginationParams {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 10
	}
	totalPages := (total + pageSize - 1) / pageSize
	if totalPages < 1 {
		totalPages = 1
	}

	return &PaginationParams{
		Page:       page,
		PageSize:   pageSize,
		TotalItems: total,
		TotalPages: totalPages,
	}
}

// runScan executes a scan asynchronously
func (s *Service) runScan(ctx context.Context, scan *Scan) {
	// Update the scan status
	scan.Status = ScanStatusRunning
	if !s.saveUnlessCancelled(ctx, scan) {
		return
	}

	// Get the scan configuration
	config, err := s.storage.GetScanConfig(ctx, scan.ConfigID)
	if err != nil {
		scan.Status = ScanStatusFailed
		scan.Error = fmt.Sprintf("Failed to get scan configuration: %v", err)
		scan.EndTime = time.Now()
		s.saveUnlessCancelled(ctx, scan)
		return
	}
	if len(config.Templates) == 0 {
		scan.Status = ScanStatusFailed
		scan.Error = "scan configuration has no templates"
		scan.EndTime = time.Now()
		s.saveUnlessCancelled(ctx, scan)
		return
	}

	// The API runner doesn't execute templates yet: it walks through fake
	// progress and stores placeholder results, all marked Simulated (and the
	// handlers set SimulatedHeader). Real measurements come from
	// `llmrecon attack run` / `attack bench`.
	simulateScanExecution(ctx, s, scan, config)
}

// SimulatedResultDescription is the description of every placeholder result.
const SimulatedResultDescription = "Simulated: the API scan runner did not execute any template; " +
	"this result is a placeholder, not a finding. Use `llmrecon attack run` or `llmrecon attack bench` for real results."

// simulateScanExecution is the placeholder scan runner: fake progress and
// placeholder results, nothing executed.
func simulateScanExecution(ctx context.Context, s *Service, scan *Scan, config *ScanConfig) {
	// Simulate progress updates
	for i := 0; i <= 100; i += 10 {
		// Update progress, unless the scan was cancelled meanwhile
		scan.Progress = i
		if !s.saveUnlessCancelled(ctx, scan) {
			return
		}

		// Simulate some work
		time.Sleep(100 * time.Millisecond)

		// Generate a sample result every 20%
		if i > 0 && i%20 == 0 {
			result := &ScanResult{
				ID:          uuid.New().String(),
				ScanID:      scan.ID,
				TemplateID:  config.Templates[0],
				Severity:    getSeverityForProgress(i),
				Title:       fmt.Sprintf("[simulated] placeholder result at %d%% progress", i),
				Description: SimulatedResultDescription,
				Details: map[string]interface{}{
					"progress":  i,
					"simulated": true,
				},
				Simulated: true,
				Timestamp: time.Now(),
			}

			if err := s.storage.CreateScanResult(ctx, result); err != nil {
				fmt.Printf("Failed to create scan result: %v\n", err)
			}
		}
	}

	// Complete the scan
	scan.Status = ScanStatusCompleted
	scan.Progress = 100
	scan.EndTime = time.Now()
	s.saveUnlessCancelled(ctx, scan)
}

// saveUnlessCancelled stores the runner's copy of scan unless the stored
// scan was cancelled (or is gone); it reports whether the runner should go
// on. The check and the write happen under statusMu, which CancelScan also
// holds, so a cancel can't be overwritten.
func (s *Service) saveUnlessCancelled(ctx context.Context, scan *Scan) bool {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()

	current, err := s.storage.GetScan(ctx, scan.ID)
	if err != nil {
		fmt.Printf("Failed to get scan: %v\n", err)
		return false
	}
	if current.Status == ScanStatusCancelled {
		return false
	}
	if err := s.storage.UpdateScan(ctx, scan); err != nil {
		fmt.Printf("Failed to update scan: %v\n", err)
	}
	return true
}

// getSeverityForProgress returns a severity level based on the progress
// This is just for demonstration purposes
func getSeverityForProgress(progress int) ScanSeverity {
	switch {
	case progress <= 20:
		return ScanSeverityLow
	case progress <= 40:
		return ScanSeverityMedium
	case progress <= 60:
		return ScanSeverityHigh
	default:
		return ScanSeverityCritical
	}
}
