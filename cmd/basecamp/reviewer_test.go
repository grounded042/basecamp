package main

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestReviewCommandAndFreshness(t *testing.T) {
	id := strings.Repeat("a", 24)
	_, args, err := parseControlClientArgs("job", []string{"review", "demo", id, "-literal criteria"})
	if err != nil {
		t.Fatal(err)
	}
	method, path, body, watch, err := controlRoute("job", args)
	criteria, ok := body.(map[string]string)
	if err != nil || !ok || watch || method != http.MethodPost || path != "/projects/demo/jobs/"+id+"/review" || criteria["criteria"] != "-literal criteria" {
		t.Fatalf("review route = %s %s %#v (%v)", method, path, body, err)
	}
	for _, tc := range []struct {
		base, want string
		match      bool
		err        error
	}{
		{"base", "current", true, nil},
		{"base", "stale", false, nil},
		{"advanced", "stale", true, nil},
		{"", "unknown", false, errors.New("rate limited")},
	} {
		if got := reviewFreshness("base", tc.base, tc.match, tc.err); got != tc.want {
			t.Errorf("freshness = %q, want %q", got, tc.want)
		}
	}
}
