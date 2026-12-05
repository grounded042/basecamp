//go:build keychainfixture

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/grounded042/basecamp/internal/publish"
	"github.com/grounded042/basecamp/internal/siwc"
)

var (
	fixtureBuild = "first"
	labelPattern = regexp.MustCompile(`^dev\.basecamp\.fixture\.[a-f0-9]{32}-[0-9]{1,2}$`)
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 3 || !labelPattern.MatchString(args[1]) || !labelPattern.MatchString(args[2]) {
		return errors.New("expected a fixture command and two synthetic labels")
	}
	command, token, key := args[0], args[1], args[2]
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) || os.Geteuid() == 0 {
		return errors.New("requires a non-root macOS login home")
	}
	path := filepath.Join(home, "Library/Keychains/login.keychain-db")
	switch command {
	case "read":
		return siwc.ProbeLoginFixture(path, token, false)
	case "rotate":
		return siwc.ProbeLoginFixture(path, token, true)
	case "sign":
		return publish.ProbeLoginFixture(path, key, false)
	case "export-denied":
		return publish.ProbeLoginFixture(path, key, true)
	case "suite":
		if len(args) != 8 {
			return errors.New("suite requires four executable paths and a bounded delay")
		}
		seconds, err := strconv.Atoi(args[7])
		if err != nil || seconds < 0 || seconds > 60 {
			return errors.New("invalid fixture delay")
		}
		time.Sleep(time.Duration(seconds) * time.Second)
		return suite(home, path, token, key, args[3:7])
	default:
		return errors.New("unknown synthetic operation")
	}
}

func suite(home, path, token, key string, paths []string) error {
	fmt.Printf("Fixture run %s, build %s, LaunchAgent PID %d\n", time.Now().UTC().Format(time.RFC3339), fixtureBuild, os.Getpid())
	publisher, unauthorized, modifiedHelper, modifiedPublisher := paths[0], paths[1], paths[2], paths[3]
	for _, bin := range paths {
		if !filepath.IsAbs(bin) {
			return errors.New("expected absolute executable paths")
		}
	}
	negative := func(err error) bool {
		// Only accept actual credential denial or a missing fixture. Launch
		// failures, an unexpected timeout or a key format error are inconclusive.
		if err == nil {
			return false
		}
		s := err.Error()
		return strings.Contains(s, "status -25308") || strings.Contains(s, "status -25293") ||
			strings.Contains(s, "status -25300") || strings.Contains(s, siwc.ErrSessionMissing.Error())
	}
	child := func(bin, operation, tokenLabel, keyLabel string) error {
		ctx, stop := context.WithTimeout(context.Background(), 8*time.Second)
		defer stop()
		cmd := exec.CommandContext(ctx, bin, operation, tokenLabel, keyLabel)
		cmd.Dir = "/"
		cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "TMPDIR=" + os.TempDir()}
		out, err := cmd.CombinedOutput()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return fmt.Errorf("fixture child: %w: %s", err, strings.TrimSpace(string(out)))
		}
		if len(out) > 0 {
			fmt.Print(string(out))
		}
		return nil
	}
	cases := []struct {
		name   string
		denial bool
		do     func() error
	}{
		{"helper reads and rotates token", false, func() error { return siwc.ProbeLoginFixture(path, token, true) }},
		{"publisher signs and verifies challenge", false, func() error { return child(publisher, "sign", token, key) }},
		{"publisher cannot export the same key", false, func() error { return child(publisher, "export-denied", token, key) }},
		{"helper denied signing", true, func() error { return publish.ProbeLoginFixture(path, key, false) }},
		{"publisher denied token read and update", true, func() error { return child(publisher, "rotate", token, key) }},
		{"unrelated executable denied token", true, func() error { return child(unauthorized, "rotate", token, key) }},
		{"unrelated executable denied signing", true, func() error { return child(unauthorized, "sign", token, key) }},
		{"modified helper with same identifier denied token", true, func() error { return child(modifiedHelper, "rotate", token, key) }},
		{"modified publisher with same identifier denied signing", true, func() error { return child(modifiedPublisher, "sign", token, key) }},
		{"helper refuses missing token", true, func() error {
			return siwc.ProbeLoginFixture(path, token[:strings.LastIndexByte(token, '-')+1]+"99", false)
		}},
		{"publisher refuses missing key", true, func() error { return child(publisher, "sign", token, key[:strings.LastIndexByte(key, '-')+1]+"99") }},
	}
	for _, test := range cases {
		err := test.do()
		if test.denial && !negative(err) || !test.denial && err != nil {
			return fmt.Errorf("FAIL %s (expected denial %t): %v", test.name, test.denial, err)
		}
		fmt.Println("PASS", test.name)
	}
	fmt.Println("PASS suite complete")
	return nil
}
