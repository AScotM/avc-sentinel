package main

import (
	"os"
	"testing"
)

func TestReport(t *testing.T) {
	file, err := os.Open("testdata/audit.log")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	events, err := parseEvents(file)
	if err != nil {
		t.Fatal(err)
	}
	report := buildReport(events, Config{}, "Enforcing")
	if report.Events != 2 || report.Denials != 2 || report.Enforcing != 1 || report.Permissive != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if report.Alerts[0].Executable != "/usr/sbin/httpd" {
		t.Fatal("missing correlated executable")
	}
	filtered := buildReport(events, Config{Permission: "write"}, "Enforcing")
	if filtered.Denials != 1 {
		t.Fatal("permission filter failed")
	}
}

func TestNoMatches(t *testing.T) {
	cases := []struct {
		diagnostic string
		expected   bool
	}{
		{"", true},
		{"<no matches>", true},
		{"no matches\n", true},
		{"Permission denied", false},
		{"Error opening audit log", false},
	}
	for _, item := range cases {
		if isNoMatches(item.diagnostic) != item.expected {
			t.Errorf("unexpected classification for %q", item.diagnostic)
		}
	}
}
