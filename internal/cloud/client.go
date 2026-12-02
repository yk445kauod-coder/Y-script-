package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

func New(baseURL, token string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   token,
		HTTP:    &http.Client{Timeout: 20 * time.Second},
	}
}

type PolicyResponse struct {
	Version string          `json:"version"`
	Policy  json.RawMessage `json:"policy"`
}

func (c *Client) FetchPolicy(ctx context.Context) (PolicyResponse, error) {
	var out PolicyResponse
	if c.BaseURL == "" || c.Token == "" {
		return out, fmt.Errorf("cloud: url/token not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/api/node/policy", nil)
	if err != nil {
		return out, err
	}
	req.Header.Set("X-Node-Token", c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("cloud: policy: %s: %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, err
	}
	if len(out.Policy) == 0 {
		return out, fmt.Errorf("cloud: empty policy")
	}
	return out, nil
}

func (c *Client) PushStatus(ctx context.Context, status any) error {
	if c.BaseURL == "" || c.Token == "" {
		return nil
	}
	b, err := json.Marshal(status)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/node/status", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Node-Token", c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return fmt.Errorf("cloud: status: %s: %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	return nil
}

type Command struct {
	ID      int64           `json:"id"`
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload"`
}

func (c *Client) FetchCommands(ctx context.Context) ([]Command, error) {
	if c.BaseURL == "" || c.Token == "" {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/api/node/commands", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Node-Token", c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cloud: commands: %s: %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Commands []Command `json:"commands"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out.Commands, nil
}

func (c *Client) AckCommands(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	b, _ := json.Marshal(map[string]any{"ids": ids})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/node/commands/ack", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Node-Token", c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("cloud: ack: %s", resp.Status)
	}
	return nil
}
