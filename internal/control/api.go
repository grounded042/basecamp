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
		j, err := s.submit(r.PathValue("project"), input.Task)
		reply(w, j, err)
	})
	mux.HandleFunc("GET /v1/projects/{project}/jobs/{job}", s.jobRead(func(j Job) any { return j }))
	mux.HandleFunc("GET /v1/projects/{project}/jobs/{job}/logs", s.jobRead(func(j Job) any { return j.Events }))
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
		p, ok := s.state.Projects[r.PathValue("project")]
		if !ok {
			reply(w, nil, missing)
			return
		}
		reply(w, render(p), nil)
	}
}

func (s *server) jobRead(render func(Job) any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		j, ok := s.state.Jobs[r.PathValue("job")]
		if !ok || j.Project != r.PathValue("project") {
			reply(w, nil, missing)
			return
		}
		reply(w, render(j), nil)
	}
}

type apiError struct {
	Error string `json:"error"`
}

func readRequest(w http.ResponseWriter, r *http.Request, value any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || d.Decode(new(any)) != io.EOF {
		reply(w, nil, invalid)
		return false
	}
	return true
}

func reply(w http.ResponseWriter, value any, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, invalid):
			status = http.StatusBadRequest
		case errors.Is(err, missing):
			status = http.StatusNotFound
		case errors.Is(err, conflict):
			status = http.StatusConflict
		}
		w.WriteHeader(status)
		value = apiError{err.Error()}
	}
	_ = json.NewEncoder(w).Encode(value)
}

// Request uses a private Unix socket exclusively. Path is an API route built
// from the client's validated identifiers.
func Request(ctx context.Context, dir, method, path string, input any) (json.RawMessage, error) {
	if err := SafeSocket(dir); err != nil {
		return nil, err
	}
	var body io.Reader
	if input != nil {
		b, err := json.Marshal(input)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	t := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", Socket(dir))
	}}
	defer t.CloseIdleConnections()
	c := &http.Client{Transport: t, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	r, err := http.NewRequestWithContext(ctx, method, "http://basecamp/v1"+path, body)
	if err != nil {
		return nil, err
	}
	if input != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	response, err := c.Do(r)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	b, err := io.ReadAll(io.LimitReader(response.Body, maxState+1))
	if err != nil || len(b) > maxState || !json.Valid(b) {
		return nil, errors.New("invalid control response")
	}
	if response.StatusCode != http.StatusOK {
		var e apiError
		if json.Unmarshal(b, &e) != nil || e.Error == "" {
			return nil, fmt.Errorf("control request failed (%d)", response.StatusCode)
		}
		return nil, errors.New(strings.ReplaceAll(e.Error, "\n", ": "))
	}
	return b, nil
}
