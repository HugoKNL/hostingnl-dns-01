package hostingnl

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

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/libdns/libdns"
)

// Provider implements libdns.Provider for Hosting.nl
type Provider struct {
	APIToken string `json:"api_token,omitempty"`
}

// Ensure Caddy knows about this module
func init() {
	caddy.RegisterModule(Provider{})
}

// CaddyModule returns the module information
func (Provider) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID: "dns.providers.hostingnl",
		New: func() caddy.Module {
			return &Provider{}
		},
	}
}

// Provision implements caddy.Provisioner
func (p *Provider) Provision(ctx caddy.Context) error {
	p.APIToken = strings.TrimSpace(caddy.NewReplacer().ReplaceAll(p.APIToken, ""))

	if p.APIToken == "" {
		path := os.Getenv("HOSTINGNL_API_TOKEN_FILE")
		if path != "" {
			data, err := os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("reading hostingnl token from file: %w", err)
			}
			p.APIToken = strings.TrimSpace(string(data))
		}
	}

	if p.APIToken == "" {
		return fmt.Errorf("no api_token set for hostingnl")
	}

	return nil
}

// UnmarshalCaddyfile implements caddyfile.Unmarshaler
func (p *Provider) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		if d.NextArg() {
			return d.ArgErr()
		}
		for nesting := d.Nesting(); d.NextBlock(nesting); {
			switch d.Val() {
			case "api_token":
				if !d.NextArg() {
					return d.ArgErr()
				}
				p.APIToken = d.Val()
				if d.NextArg() {
					return d.ArgErr()
				}
			default:
				return d.ArgErr()
			}
		}
	}
	return nil
}

// cleanupStaleTXT removes any existing TXT records with the given FQDN
// to prevent stale cached records from interfering with ACME validation.
func (p *Provider) cleanupStaleTXT(ctx context.Context, client *http.Client, zone string, fqdn string) {
	req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("https://api.hosting.nl/domains/%s/dns", zone), nil)
	if err != nil {
		return
	}
	req.Header.Set("API-TOKEN", p.APIToken)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("X-CSRF-TOKEN", "")

	resp, err := client.Do(req)
	if err != nil {
		return
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	var apiResp struct {
		Data []struct {
			ID   int    `json:"id"`
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"data"`
	}
	if err := json.Unmarshal(respBody, &apiResp); err != nil {
		return
	}

	for _, rec := range apiResp.Data {
		if rec.Type == "TXT" && rec.Name == fqdn {
			delBody, _ := json.Marshal([]struct {
				ID int `json:"id"`
			}{{ID: rec.ID}})
			delReq, _ := http.NewRequestWithContext(ctx, "DELETE",
				fmt.Sprintf("https://api.hosting.nl/domains/%s/dns", zone),
				bytes.NewBuffer(delBody),
			)
			delReq.Header.Set("API-TOKEN", p.APIToken)
			delReq.Header.Set("Content-Type", "application/json")
			delReq.Header.Set("Accept", "*/*")
			delReq.Header.Set("X-CSRF-TOKEN", "")

			delResp, err := client.Do(delReq)
			if err != nil {
				fmt.Printf("[hostingnl] pre-cleanup: failed to delete stale record %d: %v\n", rec.ID, err)
				continue
			}
			delRespBody, _ := io.ReadAll(delResp.Body)
			delResp.Body.Close()
			fmt.Printf("[hostingnl] pre-cleanup DELETE /domains/%s/dns id=%d\nResp: %d %s\n", zone, rec.ID, delResp.StatusCode, string(delRespBody))
		}
	}
}

// AppendRecords creates TXT records for DNS-01 challenge
func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	zone = strings.TrimSuffix(zone, ".")
	client := &http.Client{Timeout: 15 * time.Second}

	// Clean up stale TXT records before creating new ones to prevent
	// cached records from interfering with ACME validation
	for _, r := range records {
		rr := r.RR()
		fqdn := rr.Name + "." + zone
		p.cleanupStaleTXT(ctx, client, zone, fqdn)
	}

	for _, r := range records {
		rr := r.RR()
		quotedData := fmt.Sprintf("%q", rr.Data) // wrap TXT value in quotes for Hosting.nl
		ttl := 300
		if rr.TTL > 0 {
			ttl = int(rr.TTL.Seconds())
		}

		rec := struct {
			Name    string `json:"name"`
			Type    string `json:"type"`
			Content string `json:"content"`
			TTL     int    `json:"ttl"`
			Prio    int    `json:"prio"`
		}{
			Name:    rr.Name,
			Type:    "TXT",
			Content: quotedData,
			TTL:     ttl,
			Prio:    0,
		}

		body, _ := json.Marshal([]interface{}{rec})

		req, err := http.NewRequestWithContext(
			ctx,
			"POST",
			fmt.Sprintf("https://api.hosting.nl/domains/%s/dns", zone),
			bytes.NewBuffer(body),
		)
		if err != nil {
			return nil, err
		}

		req.Header.Set("API-TOKEN", p.APIToken)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "*/*")
		req.Header.Set("X-CSRF-TOKEN", "")

		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		respBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		fmt.Printf("[hostingnl] POST /domains/%s/dns\nSent: %s\nResp: %d %s\n", zone, string(body), resp.StatusCode, string(respBody))

		// Check for HTTP errors
		if resp.StatusCode >= 300 {
			return nil, fmt.Errorf("hostingnl API append error: %d - %s", resp.StatusCode, string(respBody))
		}

		// Also check for error object even if status is 200
		var errResp struct {
			Errors struct {
				Message string `json:"message"`
			} `json:"errors"`
		}
		if err := json.Unmarshal(respBody, &errResp); err == nil && errResp.Errors.Message != "" {
			return nil, fmt.Errorf("hostingnl API append error: %s", errResp.Errors.Message)
		}
	}

	return records, nil
}

// DeleteRecords removes TXT records after validation
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	zone = strings.TrimSuffix(zone, ".")

	req, _ := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("https://api.hosting.nl/domains/%s/dns", zone), nil)
	req.Header.Set("API-TOKEN", p.APIToken)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("X-CSRF-TOKEN", "")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	fmt.Printf("[hostingnl] GET /domains/%s/dns\nResp: %d %s\n", zone, resp.StatusCode, string(respBody))

	var apiResp struct {
		Success bool `json:"success"`
		Data    []struct {
			ID      int    `json:"id"`
			Name    string `json:"name"`
			Type    string `json:"type"`
			Content string `json:"content"`
			TTL     int    `json:"ttl"`
			Prio    int    `json:"prio"`
		} `json:"data"`
	}
	if err := json.Unmarshal(respBody, &apiResp); err != nil {
		return nil, fmt.Errorf("parsing DNS records response: %w", err)
	}
	existing := apiResp.Data

	for _, r := range records {
		rr := r.RR()
		quotedData := fmt.Sprintf("%q", rr.Data)
		fqdn := rr.Name + "." + zone // API returns FQDNs, rr.Name is relative to zone

		for _, rec := range existing {
			if rec.Type == "TXT" && rec.Name == fqdn && rec.Content == quotedData {
				body, _ := json.Marshal([]struct {
					ID int `json:"id"`
				}{{ID: rec.ID}})

				delReq, _ := http.NewRequestWithContext(
					ctx,
					"DELETE",
					fmt.Sprintf("https://api.hosting.nl/domains/%s/dns", zone),
					bytes.NewBuffer(body),
				)
				delReq.Header.Set("API-TOKEN", p.APIToken)
				delReq.Header.Set("Content-Type", "application/json")
				delReq.Header.Set("Accept", "*/*")
				delReq.Header.Set("X-CSRF-TOKEN", "")

				delResp, err := client.Do(delReq)
				if err != nil {
					return nil, err
				}
				delRespBody, _ := io.ReadAll(delResp.Body)
				delResp.Body.Close()

				fmt.Printf("[hostingnl] DELETE /domains/%s/dns\nSent: %s\nResp: %d %s\n", zone, string(body), delResp.StatusCode, string(delRespBody))

				if delResp.StatusCode >= 300 {
					return nil, fmt.Errorf("hostingnl API delete error: %d - %s", delResp.StatusCode, string(delRespBody))
				}

				// Also check for error object even if status is 200
				var errResp struct {
					Errors struct {
						Message string `json:"message"`
					} `json:"errors"`
				}
				if err := json.Unmarshal(delRespBody, &errResp); err == nil && errResp.Errors.Message != "" {
					return nil, fmt.Errorf("hostingnl API delete error: %s", errResp.Errors.Message)
				}
			}
		}
	}

	return records, nil
}

// Interface guards
var (
	_ caddy.Module          = (*Provider)(nil)
	_ caddyfile.Unmarshaler = (*Provider)(nil)
	_ caddy.Provisioner     = (*Provider)(nil)
)
