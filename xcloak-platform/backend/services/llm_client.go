package services

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func llmProvider() string {
	p := os.Getenv("LLM_PROVIDER")
	if p == "" {
		return "anthropic"
	}
	return strings.ToLower(p)
}

// CallLLM sends a prompt to the configured LLM and returns the text response.
// Never panics — all errors are returned as error values.
func CallLLM(prompt string) (string, error) {
	switch llmProvider() {
	case "ollama":
		return callOllama(context.Background(), prompt, nil)
	default:
		return callAnthropic(context.Background(), prompt, false)
	}
}

func callStructuredLLM(ctx context.Context, provider, prompt string, schema json.RawMessage) (string, error) {
	if provider == "ollama" {
		return callOllama(ctx, prompt, schema)
	}
	return callAnthropic(ctx, prompt, true)
}

func readLLMResponse(resp *http.Response, provider string) ([]byte, error) {
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned HTTP %d", provider, resp.StatusCode)
	}
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if len(body) > limit {
		return nil, fmt.Errorf("%s response exceeded the size limit", provider)
	}
	return body, nil
}

// ── Anthropic (Claude) ────────────────────────────────────────

type anthropicRequest struct {
	Model     string             `json:"model"`
	MaxTokens int                `json:"max_tokens"`
	Messages  []anthropicMessage `json:"messages"`
}

type anthropicMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type anthropicResponse struct {
	StopReason string `json:"stop_reason"`
	Content    []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func callAnthropic(ctx context.Context, prompt string, structured bool) (string, error) {
	apiKey := os.Getenv("ANTHROPIC_API_KEY")
	if apiKey == "" {
		return "", fmt.Errorf("ANTHROPIC_API_KEY not set — set it in .env or switch LLM_PROVIDER=ollama")
	}

	model := os.Getenv("ANTHROPIC_MODEL")
	if model == "" {
		model = "claude-haiku-4-5-20251001"
	}

	payload := anthropicRequest{
		Model:     model,
		MaxTokens: 1024,
		Messages:  []anthropicMessage{{Role: "user", Content: prompt}},
	}

	body, _ := json.Marshal(payload)

	req, err := http.NewRequestWithContext(ctx, "POST", "https://api.anthropic.com/v1/messages", bytes.NewBuffer(body))
	if err != nil {
		return "", fmt.Errorf("failed to build Anthropic request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", apiKey)
	req.Header.Set("anthropic-version", "2023-06-01")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("Anthropic API unreachable: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := readLLMResponse(resp, "Anthropic")
	if err != nil {
		return "", err
	}

	var result anthropicResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return "", err
	}

	if result.Error != nil || (structured && result.StopReason != "end_turn") {
		return "", fmt.Errorf("Anthropic returned an incomplete response")
	}

	for _, block := range result.Content {
		if block.Type == "text" {
			return strings.TrimSpace(block.Text), nil
		}
	}

	return "", fmt.Errorf("no text content in response")
}

// ── Ollama (local) ────────────────────────────────────────────

type ollamaRequest struct {
	Model   string          `json:"model"`
	Prompt  string          `json:"prompt"`
	Stream  bool            `json:"stream"`
	Options *ollamaOptions  `json:"options,omitempty"`
	Format  json.RawMessage `json:"format,omitempty"`
}

type ollamaOptions struct {
	NumCtx      int     `json:"num_ctx"`
	Temperature float64 `json:"temperature"`
	NumPredict  int     `json:"num_predict,omitempty"`
}

type ollamaResponse struct {
	Response   string `json:"response"`
	Done       bool   `json:"done"`
	DoneReason string `json:"done_reason"`
	Error      string `json:"error,omitempty"`
}

const maxOllamaPromptChars = 3000

func callOllama(ctx context.Context, prompt string, schema json.RawMessage) (string, error) {
	baseURL := os.Getenv("OLLAMA_URL")
	if baseURL == "" {
		baseURL = "http://localhost:11434"
	}

	model := os.Getenv("OLLAMA_MODEL")
	if model == "" {
		model = "qwen2.5:3b"
	}

	if len(schema) == 0 && len(prompt) > maxOllamaPromptChars {
		prompt = prompt[:maxOllamaPromptChars] + "\n\n[context truncated — answer based on what's above]"
	}

	payload := ollamaRequest{
		Model:  model,
		Prompt: prompt,
		Stream: false,
		Options: &ollamaOptions{
			NumCtx:      4096,
			Temperature: 0.7,
		},
	}

	if len(schema) != 0 {
		payload.Format = schema
		payload.Options = &ollamaOptions{NumCtx: 4096, Temperature: 0, NumPredict: 1600}
	}

	body, _ := json.Marshal(payload)

	// Build request safely — check error before passing to client.Do
	//nolint:gosec // G704: baseURL is set via OLLAMA_BASE_URL env var (admin-controlled config, not user input)
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(baseURL, "/")+"/api/generate", bytes.NewBuffer(body))
	if err != nil {
		return "", fmt.Errorf("failed to build Ollama request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 120 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("Ollama request failed")
	}
	defer resp.Body.Close()

	respBody, err := readLLMResponse(resp, "Ollama")
	if err != nil {
		return "", err
	}

	var result ollamaResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return "", fmt.Errorf("failed to parse Ollama response: %w", err)
	}

	if result.Error != "" || (len(schema) != 0 && (!result.Done || result.DoneReason == "length")) {
		return "", fmt.Errorf("Ollama returned an incomplete response")
	}

	return strings.TrimSpace(result.Response), nil
}
