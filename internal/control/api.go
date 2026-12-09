package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/grounded042/basecamp/internal/diskio"
)

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, s.status(), nil)
	})
	mux.HandleFunc("GET /v1/projects", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		ids := make([]string, 0, len(s.state.Projects))
		for id := range s.state.Projects {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		projects := make([]ProjectView, 0, len(ids))
		for _, id := range ids {
			projects = append(projects, s.view(s.state.Projects[id]))
		}
		s.mu.Unlock()
		reply(w, projects, nil)
	})
	mux.HandleFunc("POST /v1/projects", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			ID string `json:"id"`
		}
		if !readRequest(w, r, &input) {
			return
		}
		p, err := s.register(input.ID)
		reply(w, p, err)
	})
	mux.HandleFunc("GET /v1/projects/{project}", s.projectRead(func(p Project) any { return s.view(p) }))
	mux.HandleFunc("GET /v1/projects/{project}/jobs", s.projectRead(func(p Project) any { return s.jobList(p.ID) }))
	mux.HandleFunc("GET /v1/projects/{project}/reviews", s.projectRead(func(p Project) any {
		return pendingReviews(s.jobList(p.ID))
	}))
	mux.HandleFunc("GET /v1/reviews", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		reply(w, pendingReviews(s.jobList("")), nil)
	})
	for _, paused := range []bool{true, false} {
		action := "resume"
		if paused {
			action = "pause"
		}
		mux.HandleFunc("POST /v1/projects/{project}/"+action, func(w http.ResponseWriter, r *http.Request) {
			p, err := s.pause(r.PathValue("project"), paused)
			reply(w, p, err)
		})
	}
	mux.HandleFunc("POST /v1/projects/{project}/jobs", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Task string `json:"task"`
		}
		if !readRequest(w, r, &input) {
			return
		}
		j, err := s.submit(r.PathValue("project"), input.Task, nil)
		reply(w, j, err)
	})
	mux.HandleFunc("POST /v1/projects/{project}/jobs/{job}/review", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Criteria string `json:"criteria"`
		}
		if !readRequest(w, r, &input) {
			return
		}
		j, err := s.submit(r.PathValue("project"), "", &ReviewRequest{OriginalJob: r.PathValue("job"), Criteria: input.Criteria})
		reply(w, j, err)
	})
	mux.HandleFunc("GET /v1/projects/{project}/jobs/{job}", s.jobRead(func(j Job) any { return j }))
	mux.HandleFunc("GET /v1/projects/{project}/jobs/{job}/logs", s.jobLogs)
	mux.HandleFunc("POST /v1/projects/{project}/jobs/{job}/cancel", func(w http.ResponseWriter, r *http.Request) {
		j, err := s.cancel(r.PathValue("project"), r.PathValue("job"))
		reply(w, j, err)
	})
	mux.HandleFunc("POST /v1/projects/{project}/jobs/{job}/ack", func(w http.ResponseWriter, r *http.Request) {
		j, err := s.acknowledge(r.PathValue("project"), r.PathValue("job"))
		reply(w, j, err)
	})
	return mux
}

func pendingReviews(jobs []Job) []Job {
	out := make([]Job, 0)
	for _, j := range jobs {
		if j.Review != nil && j.Review.Acknowledged.IsZero() {
			out = append(out, j)
		}
	}
	return out
}

func (s *server) projectRead(render func(Project) any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		id := r.PathValue("project")
		p, ok := s.state.Projects[id]
		if !ok {
			reply(w, nil, projectNotFoundError(id))
			return
		}
		reply(w, render(p), nil)
	}
}

func (s *server) jobRead(render func(Job) any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		projectID, jobID := r.PathValue("project"), r.PathValue("job")
		j, ok := s.state.Jobs[jobID]
		s.mu.Unlock()
		if !ok || j.Project != projectID {
			reply(w, nil, jobNotFoundError(projectID, jobID))
			return
		}
		if j.Review != nil && j.Review.Report != nil {
			review, report := *j.Review, *j.Review.Report
			report.Freshness = "unknown"
			if checker, ok := s.runner.(interface {
				ReviewFreshness(context.Context, Job) string
			}); ok {
				report.Freshness = checker.ReviewFreshness(r.Context(), j)
			}
			review.Report = &report
			j.Review = &review
		}
		reply(w, render(j), nil)
	}
}

// APIError is a safe, structured error returned by the control HTTP API.
// The "error" field preserves compatibility with existing machine-readable clients.
type APIError struct {
	Status  int      `json:"-"`
	Message string   `json:"error"`
	Code    string   `json:"code,omitempty"`
	Reasons []string `json:"reasons,omitempty"`
	Hint    string   `json:"hint,omitempty"`
}

func (e *APIError) Error() string {
	return strings.ReplaceAll(e.Message, "\n", ": ")
}

func readRequest(w http.ResponseWriter, r *http.Request, value any) bool {
	// The task envelope can escape each ASCII byte as a six-byte JSON
	// sequence. Allow the full disk task record through the control API.
	const requestEnvelope = int64(6*diskio.MaxTask + len(`{"task":""}`) + 2) // optional CRLF
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, requestEnvelope))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || d.Decode(new(any)) != io.EOF {
		reply(w, nil, &APIError{
			Status:  http.StatusBadRequest,
			Code:    ErrCodeInvalidRequest,
			Message: "invalid JSON request body",
		})
		return false
	}
	return true
}

func reply(w http.ResponseWriter, value any, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) {
			status := apiErr.Status
			if status == 0 {
				status = http.StatusInternalServerError
			}
			w.WriteHeader(status)
			value = *apiErr
		} else {
			status := http.StatusInternalServerError
			code := ErrCodeStorageError
			switch {
			case errors.Is(err, invalid):
				status = http.StatusBadRequest
				code = ErrCodeInvalidRequest
			case errors.Is(err, missing):
				status = http.StatusNotFound
				code = ErrCodeProjectNotFound
			case errors.Is(err, conflict):
				status = http.StatusConflict
				code = ErrCodeAuthorizationDenied
			}
			w.WriteHeader(status)
			value = APIError{Message: err.Error(), Code: code}
		}
	}
	_ = json.NewEncoder(w).Encode(value)
}

// Request uses a private Unix socket exclusively. Path is an API route built
// from the client's validated identifiers.
func Request(ctx context.Context, dir, method, path string, input any) (json.RawMessage, error) {
	response, cleanup, err := openRequest(ctx, dir, method, path, input, 10*time.Second)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	return controlResponse(response)
}

// StreamLogs reads diagnostics without imposing the small control-response envelope.
func StreamLogs(ctx context.Context, dir, path string, consume func(io.Reader) error) error {
	response, cleanup, err := openRequest(ctx, dir, "GET", path, nil, 0)
	if err != nil {
		return err
	}
	defer cleanup()
	if response.StatusCode != http.StatusOK {
		_, err := controlResponse(response)
		return err
	}
	return consume(response.Body)
}

func openRequest(ctx context.Context, dir, method, path string, input any, timeout time.Duration) (*http.Response, func(), error) {
	if err := SafeSocket(dir); err != nil {
		return nil, nil, err
	}
	var body io.Reader
	if input != nil {
		b, err := json.Marshal(input)
		if err != nil {
			return nil, nil, err
		}
		body = bytes.NewReader(b)
	}
	t := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", Socket(dir))
	}}
	c := &http.Client{Transport: t, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	r, err := http.NewRequestWithContext(ctx, method, "http://basecamp/v1"+path, body)
	if err != nil {
		return nil, nil, err
	}
	if input != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	response, err := c.Do(r)
	if err != nil {
		return nil, nil, err
	}
	return response, func() {
		response.Body.Close()
		t.CloseIdleConnections()
	}, nil
}

func controlResponse(response *http.Response) (json.RawMessage, error) {
	b, err := io.ReadAll(io.LimitReader(response.Body, maxState+1))
	if err != nil || len(b) > maxState || !json.Valid(b) {
		return nil, errors.New("invalid control response")
	}
	if response.StatusCode != http.StatusOK {
		var e APIError
		if json.Unmarshal(b, &e) != nil || e.Message == "" {
			return nil, &APIError{
				Status:  response.StatusCode,
				Message: fmt.Sprintf("control request failed (%d)", response.StatusCode),
			}
		}
		e.Status = response.StatusCode
		return nil, &e
	}
	return b, nil
}
