package siwc

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestReadSessionOutputPersistsBeforeReturningAccess(t *testing.T) {
	input := `{"record":{"pendingRefresh":true}}
{"record":{"verified":true}}
{"access":"synthetic-access"}
`
	var saved []string
	access, err := readSessionOutput(strings.NewReader(input), "access", func(record []byte) error {
		saved = append(saved, string(record))
		return nil
	})
	if err != nil || access != "synthetic-access" || !reflect.DeepEqual(saved, []string{`{"pendingRefresh":true}`, `{"verified":true}`}) {
		t.Fatalf("unexpected state sequence: %v", err)
	}
	token, err := readSessionOutput(strings.NewReader(input), "access", func([]byte) error { return errors.New("store locked") })
	if err == nil || token != "" {
		t.Fatal("issued access after a persistence failure")
	}
}
