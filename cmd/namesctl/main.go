// namesctl is the operator CLI for a running NAMES gateway.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	api := flag.String("api", "http://127.0.0.1:8080", "gateway API base URL")
	token := flag.String("token", os.Getenv("NAMES_TOKEN"), "API token")
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		usage()
	}
	c := &client{base: strings.TrimRight(*api, "/"), token: *token}
	var err error
	switch args[0] {
	case "status":
		err = c.get("/api/status")
	case "devices":
		err = c.get("/api/devices")
	case "events":
		err = c.get("/api/events?limit=100")
	case "blocklist":
		err = c.get("/api/blocklist")
	case "block-device":
		err = c.post("/api/devices/"+arg(args, 1)+"/block", map[string]bool{"blocked": true})
	case "unblock-device":
		err = c.post("/api/devices/"+arg(args, 1)+"/block", map[string]bool{"blocked": false})
	case "block-network":
		err = c.post("/api/network/block", map[string]bool{"blocked": true})
	case "unblock-network":
		err = c.post("/api/network/block", map[string]bool{"blocked": false})
	case "block-domain":
		err = c.post("/api/blocklist", map[string]any{"kind": "block", "domain": arg(args, 1)})
	case "allow-domain":
		err = c.post("/api/blocklist", map[string]any{"kind": "allow", "domain": arg(args, 1)})
	case "unblock-domain":
		err = c.post("/api/blocklist", map[string]any{"kind": "block", "domain": arg(args, 1), "remove": true})
	case "reload":
		err = c.post("/api/reload", map[string]bool{})
	case "emergency":
		fmt.Println("WARNING: this removes NAT/tc/nft rules. Re-enable DHCP on the original router afterwards.")
		err = c.post("/api/emergency", map[string]bool{})
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func arg(args []string, i int) string {
	if len(args) <= i {
		fmt.Fprintln(os.Stderr, "missing argument")
		os.Exit(2)
	}
	return args[i]
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: namesctl [-api URL] [-token TOKEN] COMMAND [ARG]

  status | devices | events | blocklist
  block-device ID | unblock-device ID
  block-network | unblock-network
  block-domain DOMAIN | allow-domain DOMAIN | unblock-domain DOMAIN
  reload | emergency
`)
	os.Exit(2)
}

type client struct {
	base, token string
}

func (c *client) do(req *http.Request) error {
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	req.Header.Set("Content-Type", "application/json")
	cl := &http.Client{Timeout: 15 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var pretty bytes.Buffer
	if json.Indent(&pretty, body, "", "  ") == nil {
		fmt.Println(pretty.String())
	} else {
		fmt.Println(string(body))
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *client) get(path string) error {
	req, _ := http.NewRequest(http.MethodGet, c.base+path, nil)
	return c.do(req)
}

func (c *client) post(path string, v any) error {
	b, _ := json.Marshal(v)
	req, _ := http.NewRequest(http.MethodPost, c.base+path, bytes.NewReader(b))
	return c.do(req)
}
