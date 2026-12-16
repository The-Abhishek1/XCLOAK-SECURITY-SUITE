//go:build linux

package agent

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const maxCronFileSize = 1 << 20
const maxCronSourceRows = 6000

var cronEnvironmentAssignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*[ \t]*=`)
var cronDropInName = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
var cronScheduleShape = regexp.MustCompile(`(?i)^(?:@(?:reboot|yearly|annually|monthly|weekly|daily|midnight|hourly)|[0-9*/~,\-]+ [0-9*/~,\-]+ [0-9*/~,\-]+ (?:[0-9*/~,\-]|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)+ (?:[0-9*/~,\-]|sun|mon|tue|wed|thu|fri|sat)+)$`)

func readScheduledTaskInventory() []scheduledTaskSource {
	system, systemErr := readCronFile("/etc/crontab", true)
	dropIns, dropInErr := readCronDirectories(true, "/etc/cron.d")
	spool, spoolErr := readCronDirectories(false, "/var/spool/cron/crontabs", "/var/spool/cron/tabs", "/var/spool/cron")
	return []scheduledTaskSource{
		scheduledTaskOutcome("cron-system", system, systemErr),
		scheduledTaskOutcome("cron-drop-ins", dropIns, dropInErr),
		scheduledTaskOutcome("cron-spool", spool, spoolErr),
	}
}

func readCronDirectories(system bool, dirs ...string) ([]scheduledTaskRecord, error) {
	var rows []scheduledTaskRecord
	const maxEntries = 6000
	files := 0
	for _, dir := range dirs {
		f, err := os.Open(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		entries, err := f.ReadDir(maxEntries + 1)
		f.Close()
		if err != nil && err != io.EOF {
			return nil, err
		}
		files += len(entries)
		if files > maxEntries {
			return nil, errors.New("cron directory exceeded the entry limit")
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") ||
				(system && !cronDropInName.MatchString(name)) {
				continue
			}
			items, err := readCronFile(filepath.Join(dir, name), system)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			if len(rows)+len(items) > maxCronSourceRows {
				return nil, errors.New("cron source exceeded the record limit")
			}
			rows = append(rows, items...)
		}
	}
	return rows, nil
}

func readCronFile(path string, system bool) ([]scheduledTaskRecord, error) {
	target := path
	if system {
		resolved, err := filepath.EvalSymlinks(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		target = resolved
	}
	f, err := openFIMFile(target)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxCronFileSize {
		return nil, errors.New("cron file is not a bounded regular file")
	}
	bounded := &io.LimitedReader{R: f, N: maxCronFileSize + 1}
	rows, err := parseCronFile(bounded, path, system)
	if bounded.N == 0 {
		return nil, errors.New("cron file exceeded the read limit")
	}
	return rows, err
}

func parseCronFile(reader io.Reader, path string, system bool) ([]scheduledTaskRecord, error) {
	var rows []scheduledTaskRecord
	scanner := bufio.NewScanner(reader)
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") || cronEnvironmentAssignment.MatchString(text) {
			continue
		}
		// Cronie permits root to suppress a job's syslog entry with a leading dash.
		fields := strings.Fields(strings.TrimPrefix(text, "-"))
		scheduleEnd := 5
		if len(fields) > 0 && strings.HasPrefix(fields[0], "@") {
			scheduleEnd = 1
		}
		commandStart := scheduleEnd
		if system {
			commandStart++
		}
		if len(fields) <= commandStart {
			return nil, fmt.Errorf("incomplete cron entry at line %d", line)
		}
		schedule := strings.Join(fields[:scheduleEnd], " ")
		if len(schedule) > 255 || !cronScheduleShape.MatchString(schedule) {
			return nil, fmt.Errorf("unrecognized cron schedule at line %d", line)
		}
		owner := filepath.Base(path)
		if system {
			owner = fields[scheduleEnd]
		}
		rows = append(rows, scheduledTaskRecord{
			Name: filepath.Base(path), Location: path, Owner: owner,
			Schedule: schedule, State: "configured", Line: line,
		})
		if len(rows) > maxCronSourceRows {
			return nil, errors.New("cron file exceeded the record limit")
		}
	}
	return rows, scanner.Err()
}
