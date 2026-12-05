// Package docker reads inventory and lifecycle events from a local Docker Engine.
package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// Client uses the Unix socket selected by SHIFTSEC_DOCKER_HOST.
type Client struct {
	http      *http.Client
	imageHTTP *http.Client
}

// NewClient accepts an absolute socket path or a unix:// URL in SHIFTSEC_DOCKER_HOST.
func NewClient() *Client {
	path := os.Getenv("SHIFTSEC_DOCKER_HOST")
	if path == "" {
		path = "/var/run/docker.sock"
	}
	path = strings.TrimPrefix(path, "unix://")
	if !filepath.IsAbs(path) {
		path = ""
	}
	return newClient(path)
}

func newClient(path string) *Client {
	dialer := &net.Dialer{}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if path == "" {
				return nil, errors.New("Docker host must be an absolute Unix socket path")
			}
			return dialer.DialContext(ctx, "unix", path)
		},
		ResponseHeaderTimeout: responseTimeout,
	}
	// Image export can take time before sending headers. Its request context
	// covers both the response headers and the archive stream.
	imageTransport := transport.Clone()
	imageTransport.ResponseHeaderTimeout = 0
	imageTransport.DisableKeepAlives = true

	client := http.Client{
		Transport: getOnlyTransport{transport},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	imageClient := client
	imageClient.Transport = getOnlyTransport{imageTransport}
	return &Client{http: &client, imageHTTP: &imageClient}
}

type getOnlyTransport struct {
	next http.RoundTripper
}

func (t getOnlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet {
		return nil, errors.New("Docker transport only permits GET requests")
	}
	return t.next.RoundTrip(req)
}

func (c *Client) get(ctx context.Context, path string) (*http.Response, error) {
	return get(ctx, c.http, path)
}

func get(ctx context.Context, client *http.Client, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, statusError(resp.StatusCode)
	}
	return resp, nil
}

func (c *Client) decode(ctx context.Context, path string, result any) error {
	resp, err := c.get(ctx, path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(result)
}

type statusError int

func (e statusError) Error() string {
	return fmt.Sprintf("Docker API returned HTTP %d", e)
}
