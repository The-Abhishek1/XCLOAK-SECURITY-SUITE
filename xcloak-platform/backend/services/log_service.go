package services

import (
	"context"
	"crypto/sha256"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

// SaveLogs normalizes each log line, stores the parsed fields, then runs
// detection. The normalization step runs synchronously on the ingest path
// so parsed_fields is populated immediately — no async pipeline needed.
func SaveLogs(logs []models.Log) error {
	_, err := saveNormalizedLogs(logs, false, func(logs []models.Log) ([]models.Log, error) {
		return repositories.SaveLogs(context.Background(), logs)
	})
	return err
}

func SaveAgentLogs(ctx context.Context, logs []models.Log) (int, error) {
	return saveNormalizedLogs(logs, true, func(logs []models.Log) ([]models.Log, error) {
		return repositories.SaveLogs(ctx, logs)
	})
}

func SaveSourceLogs(ctx context.Context, sourceID int, logs []models.Log) error {
	// Older source names could exceed the endpoint_logs label column.
	for i := range logs {
		name := []rune(logs[i].LogSource)
		if len(name) > 100 {
			logs[i].LogSource = string(name[:100])
		}
	}
	_, err := saveNormalizedLogs(logs, false, func(logs []models.Log) ([]models.Log, error) {
		return repositories.SaveSourceLogs(ctx, logs, sourceID)
	})
	return err
}

func saveNormalizedLogs(logs []models.Log, recordReceipts bool, save func([]models.Log) ([]models.Log, error)) (int, error) {
	redact := os.Getenv("XCLOAK_REDACT_LOG_IDENTIFIERS") == "true"

	// Normalize each log in-place before saving.
	for i := range logs {
		logs[i] = normalizeDetectionLog(logs[i], redact, recordReceipts)
	}

	saved, err := save(logs)
	if err != nil {
		return 0, err
	}

	const syncDetectBatchLimit = 250
	if len(saved) > syncDetectBatchLimit {
		// Offload detection for very large raw bulk backfills so the HTTP
		// response cannot trip client upload timeouts once rows are committed.
		detectBatch := make([]models.Log, len(saved))
		copy(detectBatch, saved)
		go func() {
			for _, log := range detectBatch {
				DetectThreats(log)
			}
		}()
	} else {
		for _, log := range saved {
			DetectThreats(log)
		}
	}

	return len(saved), nil
}

func normalizeDetectionLog(log models.Log, redact, recordReceipts bool) models.Log {
	// PostgreSQL text cannot store a NUL byte. Keep its position visible in
	// the raw message so a single record cannot block the rest of the batch.
	log.LogSource = logStorageText(log.LogSource)
	log.LogMessage = logStorageText(log.LogMessage)
	fields := NormalizeLog(log.LogSource, log.LogMessage)
	if recordReceipts && log.LogSource == "Security" && fields.Format == "winevent" && fields.Channel == "Security" {
		if id, idErr := strconv.ParseUint(fields.EventRecordID, 10, 64); idErr == nil && id > 0 {
			if occurred, timeErr := time.Parse(time.RFC3339Nano, fields.Timestamp); timeErr == nil {
				// Event record numbers can be reused after a channel reset.
				identity := strconv.FormatUint(id, 10) + "/" + occurred.UTC().Format(time.RFC3339Nano)
				digest := sha256.Sum256([]byte(identity))
				log.ReceiptKey = digest[:]
			}
		}
	}
	if redact {
		log.LogMessage, fields = redactLogIdentifiers(log, fields)
	}
	log.ParsedFields = logStorageJSON(MarshalParsedFields(fields))
	return log
}

func logStorageText(value string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(value, "\uFFFD"), "\x00", "\u2400")
}

// A JSON event can contain escaped NULs that NormalizeLog decodes into
// structured fields. JSONB rejects those codepoints too. Skip escaped
// backslashes so the literal characters \u0000 remain searchable as written.
func logStorageJSON(encoded string) string {
	const nulEscape = `\u0000`
	if !strings.Contains(encoded, nulEscape) {
		return encoded
	}
	var out strings.Builder
	var start int
	for i := 0; i < len(encoded)-1; i++ {
		if encoded[i] != '\\' {
			continue
		}
		if strings.HasPrefix(encoded[i:], nulEscape) {
			out.WriteString(encoded[start:i])
			out.WriteRune('\u2400')
			i += len(nulEscape) - 1
			start = i + 1
		} else {
			i++
		}
	}
	out.WriteString(encoded[start:])
	return out.String()
}

var logEmail = regexp.MustCompile(`(?i)[a-z0-9.!#$%&'*+/=?^_\x60{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+`)
var logUID = regexp.MustCompile(`(?i)(\buid[=:]\s*)\d+\b`)

// Redact before persistence and detection so alert messages and downstream
// log integrations also use the redacted message.
func redactLogIdentifiers(log models.Log, fields ParsedFields) (string, ParsedFields) {
	const hidden = "[redacted]"
	var replacements []string
	for _, value := range []string{fields.User, fields.SubjectUser,
		fields.TargetUser, fields.CloudUser, fields.EmailFrom, fields.EmailTo,
		fields.SrcIP, fields.DstIP} {
		if value != "" {
			replacements = append(replacements, value, hidden)
		}
	}
	message := logEmail.ReplaceAllLiteralString(log.LogMessage, hidden)
	message = logUID.ReplaceAllString(message, "${1}"+hidden)
	if len(replacements) != 0 {
		replace := strings.NewReplacer(replacements...)
		if fields.Format == "winevent" && fields.EventRecordID != "" {
			lines := strings.Split(message, "\n")
			for i, line := range lines {
				label, value, found := strings.Cut(line, ":")
				if !found {
					lines[i] = replace.Replace(line)
					continue
				}
				switch strings.ToLower(strings.TrimSpace(label)) {
				case "event id", "event record id", "log name", "time created", "logon type", "source port", "status", "sub status":
					continue
				}
				lines[i] = label + ":" + replace.Replace(value)
			}
			message = strings.Join(lines, "\n")
		} else {
			message = replace.Replace(message)
		}
	}
	redactedFields := NormalizeLog(log.LogSource, message)
	redactedFields.UID = ""
	return message, redactedFields
}
