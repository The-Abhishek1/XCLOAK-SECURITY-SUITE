package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"xcloak-agent-desktop/models"
)

const maxAuthLogUploadBatch = 250

func uploadAuthLogs(logs []models.Log) error {
	for start := 0; start < len(logs); start += maxAuthLogUploadBatch {
		end := start + maxAuthLogUploadBatch
		if end > len(logs) {
			end = len(logs)
		}
		if err := uploadAuthLogChunk(logs[start:end]); err != nil {
			return err
		}
	}
	return nil
}

func uploadAuthLogChunk(logs []models.Log) error {
	body, err := json.Marshal(logs)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	response, err := authPostContext(ctx, "/api/agents/logs", body)
	if err != nil {
		return fmt.Errorf("%w: %w", errCollectorUpload, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: auth log upload returned HTTP %d", errCollectorUpload, response.StatusCode)
	}
	if err := checkAuthLogReceipt(response.Body, len(logs)); err != nil {
		return fmt.Errorf("%w: %w", errCollectorUpload, err)
	}
	return nil
}

func checkAuthLogReceipt(body io.Reader, count int) error {
	const maxReceipt = 4096
	data, err := io.ReadAll(io.LimitReader(body, maxReceipt+1))
	if err != nil {
		return err
	}
	var receipt struct {
		Message    string          `json:"message"`
		Received   json.RawMessage `json:"received"`
		Stored     json.RawMessage `json:"stored"`
		Duplicates json.RawMessage `json:"duplicates"`
	}
	if len(data) > maxReceipt || json.Unmarshal(data, &receipt) != nil || receipt.Message != "Logs Received" {
		return errors.New("invalid auth log receipt")
	}
	if receipt.Received == nil && receipt.Stored == nil && receipt.Duplicates == nil {
		return nil // Servers released before counted receipts.
	}
	readCount := func(raw json.RawMessage) int {
		n := -1
		if json.Unmarshal(raw, &n) != nil {
			return -1
		}
		return n
	}
	received, stored, duplicates := readCount(receipt.Received), readCount(receipt.Stored), readCount(receipt.Duplicates)
	if received != count || stored < 0 || stored > count || duplicates != count-stored {
		return errors.New("auth log receipt does not account for the entire batch")
	}
	return nil
}
