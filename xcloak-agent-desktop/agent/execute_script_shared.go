package agent

import (
	"bytes"
	"sync"
)

const maxScriptOutputBytes = 1 * 1024 * 1024 // 1 MiB combined stdout+stderr cap

// ExecuteScriptPayload is the wire format for an execute_script task,
// shared by both the Linux/macOS (execute_script.go) and Windows
// (execute_script_windows.go) implementations.
type ExecuteScriptPayload struct {
	Script string `json:"script"`
	Shell  string `json:"shell"` // "bash" | "sh" | "python3" on Linux; "powershell" | "cmd" | "python3" on Windows
	Label  string `json:"label"`
}

// limitedOutputBuffer is a concurrency-safe io.Writer that stores up to limit
// bytes and silently discards excess output so child processes never block on
// a full stdout/stderr pipe while bounding agent memory usage.
type limitedOutputBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newLimitedOutputBuffer(limit int) *limitedOutputBuffer {
	if limit <= 0 {
		limit = maxScriptOutputBytes
	}
	return &limitedOutputBuffer{limit: limit}
}

func (b *limitedOutputBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	total := len(p)
	remaining := b.limit - b.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			_, _ = b.buf.Write(p[:remaining])
			b.truncated = true
		} else {
			_, _ = b.buf.Write(p)
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return total, nil
}

func (b *limitedOutputBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.truncated {
		return b.buf.String() + "\n[OUTPUT TRUNCATED]"
	}
	return b.buf.String()
}
