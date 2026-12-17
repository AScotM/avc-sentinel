// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Record struct {
	Type   string            `json:"type"`
	Fields map[string]string `json:"fields"`
	Raw    string            `json:"raw"`
}

type Event struct {
	ID      string    `json:"id"`
	Time    time.Time `json:"time"`
	Records []Record  `json:"records"`
}

type Alert struct {
	ID          string    `json:"id"`
	Time        time.Time `json:"time"`
	Type        string    `json:"type"`
	Decision    string    `json:"decision"`
	Mode        string    `json:"mode"`
	Process     string    `json:"process"`
	PID         string    `json:"pid"`
	Executable  string    `json:"executable"`
	Source      string    `json:"source"`
	Target      string    `json:"target"`
	Class       string    `json:"class"`
	Permissions []string  `json:"permissions"`
	Paths       []string  `json:"paths"`
	Inode       string    `json:"inode"`
	Raw         string    `json:"raw"`
}

type Config struct {
	Since      string
	Until      string
	Input      string
	Process    string
	Source     string
	Target     string
	Permission string
	Class      string
	Mode       string
	Top        int
	Recent     int
	Watch      bool
	Interval   time.Duration
	Timeout    time.Duration
	JSON       bool
	CSV        bool
	NoColor    bool
}

type Count struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type Report struct {
	Generated  time.Time          `json:"generated"`
	SELinux    string             `json:"selinux_current_mode"`
	Since      string             `json:"since"`
	Events     int                `json:"matching_events"`
	Denials    int                `json:"denial_records"`
	Enforcing  int                `json:"enforcing_denials"`
	Permissive int                `json:"permissive_denials"`
	Unknown    int                `json:"unknown_mode_denials"`
	Statistics map[string][]Count `json:"statistics"`
	Alerts     []Alert            `json:"alerts"`
}

var eventPattern = regexp.MustCompile(`audit\(([0-9]+(?:\.[0-9]+)?):([0-9]+)\)`)
var fieldPattern = regexp.MustCompile(`(?:^|\s)([a-zA-Z_][a-zA-Z_0-9]*)=("(?:\\.|[^"\\])*"|[^\s]+)`)
var decisionPattern = regexp.MustCompile(`(?i)avc:\s*(denied|granted)\s*\{([^}]*)\}`)
var nodePattern = regexp.MustCompile(`(?:^|\s)node=([^\s]+)`)

func parseConfig() Config {
	var c Config
	flag.StringVar(&c.Since, "since", "today", "ausearch start time (today, yesterday, recent, boot)")
	flag.StringVar(&c.Until, "until", "", "optional ausearch end time")
	flag.StringVar(&c.Input, "input", "", "read raw audit file instead of ausearch; - for stdin")
	flag.StringVar(&c.Process, "process", "", "exact process name")
	flag.StringVar(&c.Source, "source", "", "source context or type")
	flag.StringVar(&c.Target, "target", "", "target context or type")
	flag.StringVar(&c.Permission, "permission", "", "denied permission")
	flag.StringVar(&c.Class, "class", "", "object class")
	flag.StringVar(&c.Mode, "mode", "", "event mode: enforcing, permissive, unknown")
	flag.IntVar(&c.Top, "top", 10, "maximum rows per statistic")
	flag.IntVar(&c.Recent, "recent", 10, "recent alerts to display")
	flag.BoolVar(&c.Watch, "watch", false, "refresh full report periodically")
	flag.DurationVar(&c.Interval, "interval", 5*time.Second, "watch refresh interval")
	flag.DurationVar(&c.Timeout, "timeout", 60*time.Second, "ausearch timeout")
	flag.BoolVar(&c.JSON, "json", false, "JSON output")
	flag.BoolVar(&c.CSV, "csv", false, "CSV output")
	flag.BoolVar(&c.NoColor, "no-color", false, "disable ANSI colors")
	flag.Parse()
	return c
}

func validate(c Config) error {
	if c.Top < 1 || c.Recent < 0 || c.Interval <= 0 || c.Timeout <= 0 {
		return errors.New("invalid numeric option")
	}
	if c.JSON && c.CSV || c.Watch && (c.JSON || c.CSV || c.Input == "-") {
		return errors.New("incompatible output or watch options")
	}
	if c.Mode != "" && c.Mode != "enforcing" && c.Mode != "permissive" && c.Mode != "unknown" {
		return errors.New("invalid event mode")
	}
	return nil
}

func decodeField(key, value string) string {
	if strings.HasPrefix(value, `"`) {
		if decoded, err := strconv.Unquote(value); err == nil {
			return decoded
		}
		return strings.Trim(value, `"`)
	}
	switch key {
	case "comm", "exe", "name", "path", "cwd":
		if decoded, err := hex.DecodeString(value); err == nil && len(decoded) > 0 {
			return string(decoded)
		}
	}
	return value
}

func parseFields(line string) map[string]string {
	fields := make(map[string]string)
	// USER_AVC messages often wrap the inner audit fields in single quotes.
	line = strings.ReplaceAll(line, "msg='", "msg= ")
	for _, match := range fieldPattern.FindAllStringSubmatch(line, -1) {
		key := match[1]
		value := strings.TrimSuffix(match[2], "'")
		fields[key] = decodeField(key, value)
	}
	return fields
}

func parseTime(value string) time.Time {
	parts := strings.SplitN(value, ".", 2)
	seconds, _ := strconv.ParseInt(parts[0], 10, 64)
	var nanos int64
	if len(parts) == 2 {
		fraction := parts[1] + "000000000"
		nanos, _ = strconv.ParseInt(fraction[:9], 10, 64)
	}
	return time.Unix(seconds, nanos)
}

func parseEvents(reader io.Reader) ([]Event, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	events := make(map[string]*Event)
	for scanner.Scan() {
		line := scanner.Text()
		match := eventPattern.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		id := match[1] + ":" + match[2]
		if node := nodePattern.FindStringSubmatch(line); node != nil {
			id = node[1] + ":" + id
		}
		fields := parseFields(line)
		event := events[id]
		if event == nil {
			event = &Event{ID: id, Time: parseTime(match[1])}
			events[id] = event
		}
		event.Records = append(event.Records, Record{Type: fields["type"], Fields: fields, Raw: line})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	result := make([]Event, 0, len(events))
	for _, event := range events {
		result = append(result, *event)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Time.Equal(result[j].Time) {
			return result[i].ID < result[j].ID
		}
		return result[i].Time.Before(result[j].Time)
	})
	return result, nil
}

func acquire(c Config) ([]Event, error) {
	if c.Input == "-" {
		return parseEvents(os.Stdin)
	}
	if c.Input != "" {
		file, err := os.Open(c.Input)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		return parseEvents(file)
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.Timeout)
	defer cancel()
	args := []string{"-m", "AVC,USER_AVC,SELINUX_ERR,USER_SELINUX_ERR", "-ts", c.Since, "--raw"}
	if c.Until != "" {
		args = append(args, "-te", c.Until)
	}
	command := exec.CommandContext(ctx, "ausearch", args...)
	command.Env = append(os.Environ(), "LC_ALL=C")
	var stderr strings.Builder
	command.Stderr = &stderr
	output, err := command.Output()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		var exit *exec.ExitError
		diagnostic := strings.TrimSpace(stderr.String() + "\n" + string(output))
		if errors.As(err, &exit) && exit.ExitCode() == 1 && isNoMatches(diagnostic) {
			return []Event{}, nil
		}
		return nil, fmt.Errorf("ausearch: %w: %s", err, diagnostic)
	}
	return parseEvents(strings.NewReader(string(output)))
}

// Raw ausearch output may be completely empty when no records match.
// Preserve actual diagnostics, especially permission and configuration errors.
func isNoMatches(diagnostic string) bool {
	switch strings.ToLower(strings.TrimSpace(diagnostic)) {
	case "", "<no matches>", "no matches":
		return true
	default:
		return false
	}
}

func currentMode() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "getenforce").Output()
	if err != nil {
		return "Unknown"
	}
	return strings.TrimSpace(string(output))
}

func contextType(value string) string {
	parts := strings.SplitN(value, ":", 4)
	if len(parts) >= 3 {
		return parts[2]
	}
	return value
}

func first(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func unique(values []string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result
}

func extractAlerts(event Event) []Alert {
	var process, executable, pid string
	var paths []string
	for _, record := range event.Records {
		if record.Type == "SYSCALL" {
			process = record.Fields["comm"]
			executable = record.Fields["exe"]
			pid = record.Fields["pid"]
		}
		if record.Type == "PATH" {
			paths = append(paths, record.Fields["name"])
		}
	}
	var alerts []Alert
	for _, record := range event.Records {
		switch record.Type {
		case "AVC", "USER_AVC", "SELINUX_ERR", "USER_SELINUX_ERR":
		default:
			continue
		}
		f := record.Fields
		alert := Alert{
			ID: event.ID, Time: event.Time, Type: record.Type,
			Decision: "other", Mode: "unknown", Process: first(f["comm"], process),
			PID: first(f["pid"], pid), Executable: first(f["exe"], executable),
			Source: f["scontext"], Target: f["tcontext"], Class: f["tclass"],
			Inode: f["ino"], Raw: record.Raw,
			Paths: unique(append(append([]string{}, paths...), f["path"], f["name"])),
		}
		if match := decisionPattern.FindStringSubmatch(record.Raw); match != nil {
			alert.Decision = strings.ToLower(match[1])
			alert.Permissions = strings.Fields(match[2])
		}
		switch f["permissive"] {
		case "0":
			alert.Mode = "enforcing"
		case "1":
			alert.Mode = "permissive"
		}
		alerts = append(alerts, alert)
	}
	return alerts
}

func matches(a Alert, c Config) bool {
	if c.Process != "" && a.Process != c.Process {
		return false
	}
	if c.Source != "" && a.Source != c.Source && contextType(a.Source) != c.Source {
		return false
	}
	if c.Target != "" && a.Target != c.Target && contextType(a.Target) != c.Target {
		return false
	}
	if c.Class != "" && a.Class != c.Class {
		return false
	}
	if c.Mode != "" && a.Mode != c.Mode {
		return false
	}
	if c.Permission != "" {
		for _, permission := range a.Permissions {
			if permission == c.Permission {
				return true
			}
		}
		return false
	}
	return true
}

func ranked(values map[string]int) []Count {
	result := make([]Count, 0, len(values))
	for name, count := range values {
		result = append(result, Count{name, count})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Count == result[j].Count {
			return result[i].Name < result[j].Name
		}
		return result[i].Count > result[j].Count
	})
	return result
}

func buildReport(events []Event, c Config, mode string) Report {
	report := Report{Generated: time.Now(), SELinux: mode, Since: c.Since, Statistics: make(map[string][]Count), Alerts: []Alert{}}
	counters := make(map[string]map[string]int)
	add := func(category, value string) {
		if value == "" {
			value = "(unknown)"
		}
		if counters[category] == nil {
			counters[category] = make(map[string]int)
		}
		counters[category][value]++
	}
	for _, event := range events {
		matched := false
		for _, alert := range extractAlerts(event) {
			if !matches(alert, c) {
				continue
			}
			matched = true
			report.Alerts = append(report.Alerts, alert)
			add("record types", alert.Type)
			if alert.Decision != "denied" {
				continue
			}
			report.Denials++
			switch alert.Mode {
			case "enforcing":
				report.Enforcing++
			case "permissive":
				report.Permissive++
			default:
				report.Unknown++
			}
			add("processes", alert.Process)
			add("executables", alert.Executable)
			add("PIDs", alert.PID)
			add("source types", contextType(alert.Source))
			add("target types", contextType(alert.Target))
			add("object classes", alert.Class)
			add("hourly distribution", alert.Time.Local().Format("2006-01-02 15:00 -0700"))
			add("repeated patterns", strings.Join([]string{alert.Process, contextType(alert.Source), contextType(alert.Target), alert.Class, strings.Join(alert.Permissions, ",")}, " | "))
			for _, permission := range unique(alert.Permissions) {
				add("permissions", permission)
			}
			for _, path := range alert.Paths {
				add("paths", path)
			}
		}
		if matched {
			report.Events++
		}
	}
	for category, values := range counters {
		report.Statistics[category] = ranked(values)
	}
	return report
}

// Quote control characters from untrusted audit fields before terminal output.
func safe(value string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || (r >= 127 && r <= 159) {
			return '�'
		}
		return r
	}, value)
}

func heading(value string, color bool) string {
	if color {
		return "\033[1;36m" + value + "\033[0m"
	}
	return value
}

func renderText(w io.Writer, r Report, c Config, color bool) {
	fmt.Fprintln(w, heading("AVC SENTINEL / SELINUX AUDIT INTELLIGENCE", color))
	fmt.Fprintln(w, strings.Repeat("=", 72))
	fmt.Fprintf(w, "Generated: %s\nCurrent host mode: %s\n", r.Generated.Format(time.RFC3339), safe(r.SELinux))
	if c.Input != "" {
		fmt.Fprintf(w, "Input: %s (no time filtering)\n", safe(c.Input))
	} else {
		fmt.Fprintf(w, "Since: %s\n", safe(r.Since))
	}
	fmt.Fprintf(w, "Matching events: %d | Alert records: %d | Denial records: %d\n", r.Events, len(r.Alerts), r.Denials)
	fmt.Fprintf(w, "Enforcing: %d | Permissive: %d | Unknown: %d\n", r.Enforcing, r.Permissive, r.Unknown)
	categories := []string{"record types", "processes", "executables", "PIDs", "source types", "target types", "object classes", "permissions", "paths", "hourly distribution", "repeated patterns"}
	for _, category := range categories {
		rows := r.Statistics[category]
		if len(rows) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n%s\n", heading(strings.ToUpper(category), color))
		for i, row := range rows {
			if i >= c.Top {
				break
			}
			width := int(float64(row.Count) / float64(rows[0].Count) * 24)
			if width < 1 {
				width = 1
			}
			fmt.Fprintf(w, "%6d  %-24s  %s\n", row.Count, strings.Repeat("#", width), safe(row.Name))
		}
	}
	fmt.Fprintf(w, "\n%s\n", heading("RECENT ALERTS", color))
	for i := len(r.Alerts) - 1; i >= 0 && len(r.Alerts)-1-i < c.Recent; i-- {
		a := r.Alerts[i]
		fmt.Fprintf(w, "%s  %s  %s  %s  %s:%s\n", a.Time.Local().Format("01-02 15:04:05"), safe(a.Type), safe(a.Decision), safe(a.Process), safe(a.Class), safe(strings.Join(a.Permissions, ",")))
		fmt.Fprintf(w, "  Event: %s | Mode: %s | PID: %s\n  Source: %s\n  Target: %s\n", safe(a.ID), a.Mode, safe(a.PID), safe(a.Source), safe(a.Target))
		if len(a.Paths) > 0 {
			fmt.Fprintf(w, "  Paths: %s\n", safe(strings.Join(a.Paths, ", ")))
		}
	}
	if len(r.Alerts) == 0 {
		fmt.Fprintln(w, "No matching SELinux audit records in the available data.")
	}
	fmt.Fprintln(w, "\nREAD-ONLY ANALYSIS / NO POLICY MODIFICATIONS")
	if r.Denials > 0 {
		fmt.Fprintln(w, "Investigate contexts (ls -Z), expected labels (matchpathcon), and documented booleans.\nCorrelate the full audit event before changing policy. Permissive denials may not block access.")
	}
}

func renderCSV(w io.Writer, r Report) error {
	writer := csv.NewWriter(w)
	if err := writer.Write([]string{"event", "time", "type", "decision", "mode", "process", "pid", "executable", "source", "target", "class", "permissions", "paths", "inode"}); err != nil {
		return err
	}
	for _, a := range r.Alerts {
		if err := writer.Write([]string{a.ID, a.Time.Format(time.RFC3339Nano), a.Type, a.Decision, a.Mode, a.Process, a.PID, a.Executable, a.Source, a.Target, a.Class, strings.Join(a.Permissions, " "), strings.Join(a.Paths, ";"), a.Inode}); err != nil {
			return err
		}
	}
	writer.Flush()
	return writer.Error()
}

func run(c Config) error {
	info, _ := os.Stdout.Stat()
	terminal := info != nil && info.Mode()&os.ModeCharDevice != 0 && os.Getenv("TERM") != "dumb"
	color := terminal && !c.NoColor && os.Getenv("NO_COLOR") == ""
	for {
		events, err := acquire(c)
		if err != nil {
			return err
		}
		report := buildReport(events, c, currentMode())
		if c.JSON {
			encoder := json.NewEncoder(os.Stdout)
			encoder.SetIndent("", "  ")
			return encoder.Encode(report)
		}
		if c.CSV {
			return renderCSV(os.Stdout, report)
		}
		if c.Watch && terminal {
			fmt.Print("\033[2J\033[H")
		}
		renderText(os.Stdout, report, c, color)
		if !c.Watch {
			return nil
		}
		time.Sleep(c.Interval)
	}
}

func main() {
	config := parseConfig()
	if err := validate(config); err != nil {
		fmt.Fprintln(os.Stderr, "Configuration:", err)
		os.Exit(2)
	}
	if err := run(config); err != nil {
		fmt.Fprintln(os.Stderr, "avc-sentinel:", err)
		os.Exit(1)
	}
}
