// Package decision defines the Phase 2 AI contracts. Nothing here ships a
// model: the types exist so the domain classifier, the encrypted-traffic
// classifier and the natural-language policy translator can be added behind
// stable interfaces, with a human review step before any rule is applied.
package decision

import (
	"context"
	"time"

	"names/internal/policy"
)

// Flow is the feature vector available without decrypting anything: sizes,
// timing, direction, TLS fingerprints and the metadata DNS already revealed.
type Flow struct {
	DeviceID  string        `json:"device_id"`
	SrcIP     string        `json:"src_ip"`
	DstIP     string        `json:"dst_ip"`
	Host      string        `json:"host,omitempty"`
	SNI       string        `json:"sni,omitempty"`
	Port      int           `json:"port"`
	Protocol  string        `json:"protocol"`
	BytesDown int64         `json:"bytes_down"`
	BytesUp   int64         `json:"bytes_up"`
	Started   time.Time     `json:"started"`
	Duration  time.Duration `json:"duration"`
	JA3       string        `json:"ja3,omitempty"`
	JA4       string        `json:"ja4,omitempty"`
}

type Label struct {
	Category   string  `json:"category"`
	Confidence float64 `json:"confidence"`
	Source     string  `json:"source"` // list | ml | llm
}

type Classifier interface {
	Name() string
	Classify(ctx context.Context, flow Flow) (Label, error)
}

// ReviewItem is a proposal that a human must approve. The AI never writes a
// rule directly into the signed policy.
type ReviewItem struct {
	ID       string    `json:"id"`
	Domain   string    `json:"domain,omitempty"`
	Flow     *Flow     `json:"flow,omitempty"`
	Proposed Label     `json:"proposed"`
	Status   string    `json:"status"` // pending | approved | rejected
	Created  time.Time `json:"created"`
}

type ReviewQueue interface {
	Enqueue(ctx context.Context, item ReviewItem) error
	List(ctx context.Context, status string) ([]ReviewItem, error)
	Approve(ctx context.Context, id string) error
	Reject(ctx context.Context, id string) error
}

// PolicyTranslator turns a natural-language instruction into candidate rules.
// The caller must show them to an administrator and only then sign the policy.
type PolicyTranslator interface {
	Translate(ctx context.Context, instruction string) ([]policy.Rule, error)
}
