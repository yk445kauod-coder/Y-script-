// Package ai is the Phase 2 policy assistant. It talks to an LLM to propose
// rules, but never applies them: the caller must show the proposal to an
// administrator and save an approved policy.
package ai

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

	"names/internal/policy"
)

type Client struct {
	http *http.Client
}

func New() *Client {
	return &Client{http: &http.Client{Timeout: 45 * time.Second}}
}

type Translation struct {
	Rules       []policy.Rule `json:"rules"`
	Explanation string        `json:"explanation"`
}

type Classification struct {
	Category   string  `json:"category"`
	Confidence float64 `json:"confidence"`
	Reason     string  `json:"reason"`
}

func (c *Client) Providers() []string {
	var out []string
	for _, p := range []struct{ name, env string }{
		{"gemini", "GEMINI_API_KEY"},
		{"openrouter", "OPENROUTER_API_KEY"},
		{"pollinations", "POLLINATIONS_API_KEY"},
	} {
		if os.Getenv(p.env) != "" {
			out = append(out, p.name)
		}
	}
	return out
}

func (c *Client) TranslatePolicy(ctx context.Context, instruction string) (Translation, error) {
	prompt := `You compile network access policy for NAMES.
Return ONLY JSON with this shape:
{"rules":[{"id":"ai-1","priority":200,"action":"block|allow|throttle|verify","match":{"groups":["..."],"domains":["example.com"],"categories":["..."],"ports":[443]},"schedule":{"days":[0,1,2,3,4,5,6],"from":"22:00","to":"06:00"}}],"explanation":"short Arabic explanation"}
Rules:
- domains are lowercase, no scheme, no path.
- priority 100..900; lower wins.
- only include fields that matter.
- never invent group IDs not present in the instruction; if the instruction is general, omit groups.
- if the instruction is unclear, return an empty rules list and explain why.
Administrator instruction: ` + instruction

	raw, err := c.complete(ctx, prompt)
	if err != nil {
		return Translation{}, err
	}
	var out Translation
	if err := json.Unmarshal([]byte(extractJSON(raw)), &out); err != nil {
		return Translation{}, fmt.Errorf("ai: parse translation: %w", err)
	}
	for i := range out.Rules {
		r := &out.Rules[i]
		if r.ID == "" {
			r.ID = fmt.Sprintf("ai-%d", i+1)
		}
		if r.Priority == 0 {
			r.Priority = 200
		}
		switch r.Action {
		case policy.Allow, policy.Block, policy.Throttle, policy.Verify:
		default:
			return Translation{}, fmt.Errorf("ai: invalid action %q", r.Action)
		}
	}
	return out, nil
}

func (c *Client) ClassifyDomain(ctx context.Context, domain string) (Classification, error) {
	prompt := `Classify this domain for a school/enterprise network filter.
Return ONLY JSON: {"category":"education|games|social|video|news|shopping|adult|malware|business|other","confidence":0.0,"reason":"short Arabic reason"}.
Domain: ` + domain
	raw, err := c.complete(ctx, prompt)
	if err != nil {
		return Classification{}, err
	}
	var out Classification
	if err := json.Unmarshal([]byte(extractJSON(raw)), &out); err != nil {
		return Classification{}, fmt.Errorf("ai: parse classification: %w", err)
	}
	if out.Category == "" {
		out.Category = "other"
	}
	return out, nil
}

func (c *Client) complete(ctx context.Context, prompt string) (string, error) {
	if key := os.Getenv("GEMINI_API_KEY"); key != "" {
		if s, err := c.gemini(ctx, key, prompt); err == nil {
			return s, nil
		}
	}
	if key := os.Getenv("OPENROUTER_API_KEY"); key != "" {
		if s, err := c.openAICompatible(ctx, "https://openrouter.ai/api/v1/chat/completions", key, "google/gemini-3.5-flash-lite", prompt); err == nil {
			return s, nil
		}
	}
	if key := os.Getenv("POLLINATIONS_API_KEY"); key != "" {
		if s, err := c.openAICompatible(ctx, "https://text.pollinations.ai/openai", key, "openai-fast", prompt); err == nil {
			return s, nil
		}
	}
	return "", fmt.Errorf("ai: no configured provider answered (set GEMINI_API_KEY, OPENROUTER_API_KEY or POLLINATIONS_API_KEY)")
}

func (c *Client) gemini(ctx context.Context, key, prompt string) (string, error) {
	body := map[string]any{
		"contents": []any{map[string]any{"parts": []any{map[string]any{"text": prompt}}}},
		"generationConfig": map[string]any{
			"temperature":      0.1,
			"responseMimeType": "application/json",
		},
	}
	var out struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := c.postJSON(ctx, "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent", map[string]string{"x-goog-api-key": key}, body, &out); err != nil {
		return "", err
	}
	if len(out.Candidates) == 0 || len(out.Candidates[0].Content.Parts) == 0 {
		return "", fmt.Errorf("ai: gemini returned no text")
	}
	return out.Candidates[0].Content.Parts[0].Text, nil
}

func (c *Client) openAICompatible(ctx context.Context, url, key, model, prompt string) (string, error) {
	body := map[string]any{
		"model":       model,
		"temperature": 0.1,
		"messages":    []any{map[string]any{"role": "user", "content": prompt}},
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := c.postJSON(ctx, url, map[string]string{"Authorization": "Bearer " + key}, body, &out); err != nil {
		return "", err
	}
	if len(out.Choices) == 0 {
		return "", fmt.Errorf("ai: provider returned no choices")
	}
	return out.Choices[0].Message.Content, nil
}

func (c *Client) postJSON(ctx context.Context, url string, headers map[string]string, body any, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("ai: %s: %s", resp.Status, truncate(string(raw), 200))
	}
	return json.Unmarshal(raw, out)
}

func extractJSON(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "{"); i >= 0 {
		if j := strings.LastIndex(s, "}"); j > i {
			return s[i : j+1]
		}
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
