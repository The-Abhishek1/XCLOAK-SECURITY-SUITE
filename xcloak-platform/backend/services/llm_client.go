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

// LLMConfig allows callers (such as per-tenant Settings -> AI -> Models) to
// override the default environment-driven LLM configuration.
type LLMConfig struct {
	Provider    string
	Model       string
	APIKey      string
	Endpoint    string
	MaxTokens   int
	Temperature float64
}

func llmProvider() string {
	p := os.Getenv("LLM_PROVIDER")
	if p == "" {
		return "anthropic"
	}
	return strings.ToLower(p)
}

// DefaultLLMConfigResolver is an optional hook (registered by package api)
// that looks up an enabled default AI provider from stte_ai_config when no
// explicit per-call LLMConfig is passed to CallLLM.
var DefaultLLMConfigResolver func() *LLMConfig

// CallLLM sends a prompt to the configured LLM and returns the text response.
// Never panics — all errors are returned as error values.
func CallLLM(prompt string) (string, error) {
	var cfg *LLMConfig
	if DefaultLLMConfigResolver != nil {
		cfg = DefaultLLMConfigResolver()
	}
	return CallLLMWithConfig(prompt, cfg)
}

// CallLLMWithConfig sends a prompt using an explicit tenant LLMConfig when
// provided, falling back to environment configuration when cfg is nil.
func CallLLMWithConfig(prompt string, cfg *LLMConfig) (string, error) {
	provider := llmProvider()
	if cfg != nil && strings.TrimSpace(cfg.Provider) != "" {
		provider = strings.ToLower(strings.TrimSpace(cfg.Provider))
	}
	ctx := context.Background()
	switch provider {
	case "ollama", "local":
		return callOllamaWithConfig(ctx, prompt, nil, cfg)
	case "openai", "azure", "groq", "openrouter":
		return callOpenAICompatible(ctx, prompt, cfg)
	case "gemini", "google":
		return callGemini(ctx, prompt, cfg)
	default:
		return callAnthropicWithConfig(ctx, prompt, false, cfg)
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
	return callAnthropicWithConfig(ctx, prompt, structured, nil)
}

func callAnthropicWithConfig(ctx context.Context, prompt string, structured bool, cfg *LLMConfig) (string, error) {
	apiKey := ""
	if cfg != nil && strings.TrimSpace(cfg.APIKey) != "" {
		apiKey = strings.TrimSpace(cfg.APIKey)
	}
	if apiKey == "" {
		apiKey = os.Getenv("ANTHROPIC_API_KEY")
	}
	if apiKey == "" {
		return "", fmt.Errorf("ANTHROPIC_API_KEY not set — configure an AI provider in Settings → AI → Models or set LLM_PROVIDER=ollama")
	}

	model := ""
	if cfg != nil && strings.TrimSpace(cfg.Model) != "" {
		model = strings.TrimSpace(cfg.Model)
	}
	if model == "" {
		model = os.Getenv("ANTHROPIC_MODEL")
	}
	if model == "" {
		model = "claude-haiku-4-5-20251001"
	}

	maxTokens := 1536
	if cfg != nil && cfg.MaxTokens > 0 {
		maxTokens = cfg.MaxTokens
	}

	endpoint := "https://api.anthropic.com/v1/messages"
	if cfg != nil && strings.TrimSpace(cfg.Endpoint) != "" {
		endpoint = strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
		if !strings.HasSuffix(endpoint, "/messages") {
			endpoint += "/v1/messages"
		}
		if err := CheckURL(endpoint); err != nil {
			return "", fmt.Errorf("invalid Anthropic endpoint: %w", err)
		}
	}

	payload := anthropicRequest{
		Model:     model,
		MaxTokens: maxTokens,
		Messages:  []anthropicMessage{{Role: "user", Content: prompt}},
	}

	body, _ := json.Marshal(payload) // #nosec G104 -- error is intentionally ignored at this call site

	// #nosec G704: endpoint is validated by CheckURL and dialed through NewSafeHTTPClient
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewBuffer(body))
	if err != nil {
		return "", fmt.Errorf("failed to build Anthropic request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", apiKey)
	req.Header.Set("anthropic-version", "2023-06-01")

	client := NewSafeHTTPClient(30 * time.Second)
	resp, err := client.Do(req) // #nosec G704 -- request was built from an admin-configured or CheckURL-validated endpoint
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
	return callOllamaWithConfig(ctx, prompt, schema, nil)
}

func callOllamaWithConfig(ctx context.Context, prompt string, schema json.RawMessage, cfg *LLMConfig) (string, error) {
	baseURL := ""
	if cfg != nil && strings.TrimSpace(cfg.Endpoint) != "" {
		baseURL = strings.TrimSpace(cfg.Endpoint)
	}
	if baseURL == "" {
		baseURL = os.Getenv("OLLAMA_BASE_URL")
	}
	if baseURL == "" {
		baseURL = os.Getenv("OLLAMA_URL")
	}
	if baseURL == "" {
		baseURL = "http://localhost:11434"
	}

	model := ""
	if cfg != nil && strings.TrimSpace(cfg.Model) != "" {
		model = strings.TrimSpace(cfg.Model)
	}
	if model == "" {
		model = os.Getenv("OLLAMA_MODEL")
	}
	if model == "" {
		model = "qwen2.5:3b"
	}

	temp := 0.7
	if cfg != nil && cfg.Temperature > 0 {
		temp = cfg.Temperature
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
			Temperature: temp,
		},
	}

	if len(schema) != 0 {
		payload.Format = schema
		payload.Options = &ollamaOptions{NumCtx: 4096, Temperature: 0, NumPredict: 1600}
	}

	body, _ := json.Marshal(payload) // #nosec G104 -- error is intentionally ignored at this call site

	// Build request safely — check error before passing to client.Do
	// #nosec G704: baseURL is set via OLLAMA_BASE_URL env var (admin-controlled config, not user input)
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(baseURL, "/")+"/api/generate", bytes.NewBuffer(body))
	if err != nil {
		return "", fmt.Errorf("failed to build Ollama request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 120 * time.Second}
	resp, err := client.Do(req) // #nosec G704 -- request was built from an admin-configured or CheckURL-validated endpoint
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

// ── OpenAI-compatible (OpenAI, Azure, Groq, OpenRouter) ───────

func callOpenAICompatible(ctx context.Context, prompt string, cfg *LLMConfig) (string, error) {
	apiKey := ""
	if cfg != nil {
		apiKey = strings.TrimSpace(cfg.APIKey)
	}
	if apiKey == "" {
		apiKey = os.Getenv("OPENAI_API_KEY")
	}
	if apiKey == "" {
		return "", fmt.Errorf("OpenAI API key not configured — add it in Settings → AI → Models")
	}
	model := "gpt-4o-mini"
	if cfg != nil && strings.TrimSpace(cfg.Model) != "" {
		model = strings.TrimSpace(cfg.Model)
	}
	endpoint := "https://api.openai.com/v1/chat/completions"
	if cfg != nil && strings.TrimSpace(cfg.Endpoint) != "" {
		ep := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
		if strings.HasSuffix(ep, "/chat/completions") {
			endpoint = ep
		} else {
			endpoint = ep + "/chat/completions"
		}
		if err := CheckURL(endpoint); err != nil {
			return "", fmt.Errorf("invalid OpenAI-compatible endpoint: %w", err)
		}
	}
	maxTokens := 1536
	if cfg != nil && cfg.MaxTokens > 0 {
		maxTokens = cfg.MaxTokens
	}
	payload := map[string]interface{}{
		"model":      model,
		"max_tokens": maxTokens,
		"messages":   []map[string]string{{"role": "user", "content": prompt}},
	}
	body, _ := json.Marshal(payload) // #nosec G104 -- error is intentionally ignored at this call site
	// #nosec G704: endpoint is validated by CheckURL and dialed through NewSafeHTTPClient
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewBuffer(body))
	if err != nil {
		return "", fmt.Errorf("failed to build OpenAI request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)

	client := NewSafeHTTPClient(45 * time.Second)
	resp, err := client.Do(req) // #nosec G704 -- request was built from an admin-configured or CheckURL-validated endpoint
	if err != nil {
		return "", fmt.Errorf("OpenAI-compatible API unreachable: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := readLLMResponse(resp, "OpenAI")
	if err != nil {
		return "", err
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", err
	}
	if len(parsed.Choices) == 0 || strings.TrimSpace(parsed.Choices[0].Message.Content) == "" {
		return "", fmt.Errorf("empty response from OpenAI-compatible provider")
	}
	return strings.TrimSpace(parsed.Choices[0].Message.Content), nil
}

// ── Google Gemini ─────────────────────────────────────────────

func callGemini(ctx context.Context, prompt string, cfg *LLMConfig) (string, error) {
	apiKey := ""
	if cfg != nil {
		apiKey = strings.TrimSpace(cfg.APIKey)
	}
	if apiKey == "" {
		apiKey = os.Getenv("GEMINI_API_KEY")
	}
	if apiKey == "" {
		return "", fmt.Errorf("Gemini API key not configured — add it in Settings → AI → Models")
	}
	model := "gemini-2.0-flash"
	if cfg != nil && strings.TrimSpace(cfg.Model) != "" {
		model = strings.TrimSpace(cfg.Model)
	}
	endpoint := fmt.Sprintf("https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent?key=%s", model, apiKey)
	payload := map[string]interface{}{
		"contents": []map[string]interface{}{
			{"parts": []map[string]string{{"text": prompt}}},
		},
	}
	body, _ := json.Marshal(payload) // #nosec G104 -- error is intentionally ignored at this call site
	// #nosec G704: Google Gemini official endpoint with admin-configured model and API key
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewBuffer(body))
	if err != nil {
		return "", fmt.Errorf("failed to build Gemini request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := NewSafeHTTPClient(45 * time.Second)
	resp, err := client.Do(req) // #nosec G704 -- request was built from an admin-configured or CheckURL-validated endpoint
	if err != nil {
		return "", fmt.Errorf("Gemini API unreachable: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := readLLMResponse(resp, "Gemini")
	if err != nil {
		return "", err
	}
	var parsed struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", err
	}
	if len(parsed.Candidates) == 0 || len(parsed.Candidates[0].Content.Parts) == 0 {
		return "", fmt.Errorf("empty response from Gemini")
	}
	return strings.TrimSpace(parsed.Candidates[0].Content.Parts[0].Text), nil
}
