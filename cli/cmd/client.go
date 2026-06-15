package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// defaultAPIURL is used when neither the --api flag nor the AEGIS_API_URL
// environment variable is set.
const defaultAPIURL = "http://localhost:8088"

// ---------------------------------------------------------------------------
// Response structs (matching the Aegis REST contract field names exactly).
// ---------------------------------------------------------------------------

// Health is the response from GET /health.
type Health struct {
	Status            string `json:"status"`
	VectorStoreLoaded bool   `json:"vector_store_loaded"`
	RiskModelLoaded   bool   `json:"risk_model_loaded"`
	CVECount          int    `json:"cve_count"`
	NodeCount         int    `json:"node_count"`
}

// FirmwareComponent is a single piece of firmware on a ServerNode.
type FirmwareComponent struct {
	ComponentID string `json:"component_id"`
	Name        string `json:"name"`
	Vendor      string `json:"vendor"`
	Model       string `json:"model"`
	Version     string `json:"version"`
	RedfishURI  string `json:"redfish_uri"`
}

// ServerNode is an inventory entry returned by GET /inventory[/{id}].
type ServerNode struct {
	NodeID           string              `json:"node_id"`
	Hostname         string              `json:"hostname"`
	AssetCriticality string              `json:"asset_criticality"`
	InternetFacing   bool                `json:"internet_facing"`
	Components       []FirmwareComponent `json:"components"`
}

// VulnerabilityFinding is a single triaged vulnerability.
type VulnerabilityFinding struct {
	ComponentID string  `json:"component_id"`
	CVEID       string  `json:"cve_id"`
	Severity    string  `json:"severity"`
	RiskScore   float64 `json:"risk_score"`
	Priority    string  `json:"priority"`
	Rationale   string  `json:"rationale"`
	Remediation string  `json:"remediation"`
}

// TriageReport is the output of a scan / GET /triage/{id}.
type TriageReport struct {
	NodeID            string                 `json:"node_id"`
	Hostname          string                 `json:"hostname"`
	GeneratedAt       string                 `json:"generated_at"`
	Findings          []VulnerabilityFinding `json:"findings"`
	ExecutiveSummary  string                 `json:"executive_summary"`
	Model             string                 `json:"model"`
	ComponentsScanned int                    `json:"components_scanned"`
	CVEsConsidered    int                    `json:"cves_considered"`
}

// ---------------------------------------------------------------------------
// HTTP client helper.
// ---------------------------------------------------------------------------

// isTerminal reports whether f refers to a character device (a TTY). This avoids
// pulling in a third-party isatty dependency; the only external dep is Cobra.
func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// Client is a thin REST client for the Aegis service.
type Client struct {
	BaseURL string
	HTTP    *http.Client
}

// newClient builds a Client using the resolved base URL (apiURL flag takes
// precedence, then AEGIS_API_URL, then the default).
func newClient() *Client {
	base := apiURL
	if base == "" {
		base = os.Getenv("AEGIS_API_URL")
	}
	if base == "" {
		base = defaultAPIURL
	}
	base = strings.TrimRight(base, "/")
	return &Client{
		BaseURL: base,
		HTTP:    &http.Client{Timeout: 120 * time.Second},
	}
}

// do performs an HTTP request, encodes body as JSON when non-nil, and decodes a
// 2xx JSON response into out. Non-2xx responses and transport errors are turned
// into readable errors.
func (c *Client) do(method, path string, body, out interface{}) error {
	var reqBody io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encoding request body: %w", err)
		}
		reqBody = bytes.NewReader(buf)
	}

	req, err := http.NewRequest(method, c.BaseURL+path, reqBody)
	if err != nil {
		return fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return c.transportError(err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &httpError{
			StatusCode: resp.StatusCode,
			Status:     resp.Status,
			Body:       strings.TrimSpace(string(respBody)),
		}
	}

	if out != nil {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("decoding response from %s: %w", c.BaseURL+path, err)
		}
	}
	return nil
}

// transportError converts low-level transport failures into a friendly message,
// with a hint when the service appears to be down.
func (c *Client) transportError(err error) error {
	msg := err.Error()
	var uerr *url.Error
	if errors.As(err, &uerr) {
		msg = uerr.Err.Error()
	}
	if strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "no such host") ||
		strings.Contains(msg, "Client.Timeout") ||
		strings.Contains(msg, "dial tcp") {
		return fmt.Errorf("could not reach the Aegis service at %s: %s\n  hint: is the service running? set AEGIS_API_URL or pass --api to point at it", c.BaseURL, msg)
	}
	return fmt.Errorf("request to %s failed: %s", c.BaseURL, msg)
}

// httpError represents a non-2xx HTTP response.
type httpError struct {
	StatusCode int
	Status     string
	Body       string
}

func (e *httpError) Error() string {
	if e.Body != "" {
		return fmt.Sprintf("server returned %s: %s", e.Status, e.Body)
	}
	return fmt.Sprintf("server returned %s", e.Status)
}

// isNotFound reports whether err is a 404 httpError.
func isNotFound(err error) bool {
	var he *httpError
	if errors.As(err, &he) {
		return he.StatusCode == http.StatusNotFound
	}
	return false
}

// ---------------------------------------------------------------------------
// Typed API calls.
// ---------------------------------------------------------------------------

func (c *Client) GetHealth() (*Health, error) {
	var h Health
	if err := c.do(http.MethodGet, "/health", nil, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

func (c *Client) GetInventory() ([]ServerNode, error) {
	var nodes []ServerNode
	if err := c.do(http.MethodGet, "/inventory", nil, &nodes); err != nil {
		return nil, err
	}
	return nodes, nil
}

func (c *Client) GetNode(nodeID string) (*ServerNode, error) {
	var n ServerNode
	if err := c.do(http.MethodGet, "/inventory/"+url.PathEscape(nodeID), nil, &n); err != nil {
		return nil, err
	}
	return &n, nil
}

func (c *Client) Scan(nodeID string) (*TriageReport, error) {
	var r TriageReport
	body := map[string]string{"node_id": nodeID}
	if err := c.do(http.MethodPost, "/scan", body, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func (c *Client) GetTriage(nodeID string) (*TriageReport, error) {
	var r TriageReport
	if err := c.do(http.MethodGet, "/triage/"+url.PathEscape(nodeID), nil, &r); err != nil {
		return nil, err
	}
	return &r, nil
}
