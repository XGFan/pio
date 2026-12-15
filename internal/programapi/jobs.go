package programapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/XGFan/joy-api/apikit"
	"github.com/guofan/pio/internal/api"
)

const (
	jobRetention  = 24 * time.Hour
	jobMaxRuntime = 5 * time.Minute
	jobRetryAfter = 2
)

type latencyJobStore struct {
	mu   sync.Mutex
	jobs map[string]*LatencyTest
	now  func() time.Time
}

func newLatencyJobStore(now func() time.Time) *latencyJobStore {
	if now == nil {
		now = time.Now
	}
	return &latencyJobStore{
		jobs: make(map[string]*LatencyTest),
		now:  now,
	}
}

func newJobID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "lt_" + hex.EncodeToString(b[:])
}

func (s *latencyJobStore) create() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	s.pruneLocked(now)
	id := newJobID()
	for _, exists := s.jobs[id]; exists; _, exists = s.jobs[id] {
		id = newJobID()
	}
	s.jobs[id] = &LatencyTest{
		ID:        id,
		Status:    apikit.JobQueued,
		CreatedAt: now,
	}
	return id
}

func (s *latencyJobStore) markRunning(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[id]
	if !ok {
		return
	}
	now := s.now().UTC()
	job.Status = apikit.JobRunning
	job.StartedAt = &now
}

func (s *latencyJobStore) markSucceeded(id string, results []api.LatencyResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[id]
	if !ok {
		return
	}
	now := s.now().UTC()
	out := make([]LatencyResult, 0, len(results))
	for _, r := range results {
		out = append(out, LatencyResult{
			UpstreamID: r.UpstreamID,
			OK:         r.OK,
			LatencyMS:  r.LatencyMS,
		})
	}
	job.Status = apikit.JobSucceeded
	job.CompletedAt = &now
	job.Results = out
	job.Error = nil
}

func (s *latencyJobStore) markFailed(id string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[id]
	if !ok {
		return
	}
	now := s.now().UTC()
	msg := "Latency test failed"
	if errors.Is(err, context.Canceled) {
		msg = "Latency test cancelled"
	} else if errors.Is(err, context.DeadlineExceeded) {
		msg = "Latency test timed out"
	}
	job.Status = apikit.JobFailed
	job.CompletedAt = &now
	job.Results = nil
	job.Error = &apikit.JobError{
		Code:    "internal",
		Message: msg,
	}
}

func (s *latencyJobStore) get(id string) (*LatencyTest, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	job, ok := s.jobs[id]
	if !ok {
		return nil, false
	}
	if job.CompletedAt != nil && now.Sub(*job.CompletedAt) >= jobRetention {
		delete(s.jobs, id)
		return nil, false
	}
	return cloneLatencyTest(job), true
}

func (s *latencyJobStore) pruneLocked(now time.Time) {
	for id, job := range s.jobs {
		if job.CompletedAt != nil && now.Sub(*job.CompletedAt) >= jobRetention {
			delete(s.jobs, id)
		}
	}
}

func cloneLatencyTest(src *LatencyTest) *LatencyTest {
	cp := *src
	if src.StartedAt != nil {
		t := *src.StartedAt
		cp.StartedAt = &t
	}
	if src.CompletedAt != nil {
		t := *src.CompletedAt
		cp.CompletedAt = &t
	}
	if src.Results != nil {
		cp.Results = append([]LatencyResult(nil), src.Results...)
	}
	if src.Error != nil {
		e := *src.Error
		cp.Error = &e
	}
	return &cp
}
