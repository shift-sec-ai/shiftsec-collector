package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const (
	initialDelay = 30 * time.Second
	maxDelay     = 10 * time.Minute
)

var errNonLoopbackDial = errors.New("local HTTP heartbeat requires a loopback address")

type Client struct {
	base   *url.URL
	token  string
	http   *http.Client
	logger *log.Logger
	wait   func(context.Context, time.Duration) error
}

func New(apiURL, token string, logger *log.Logger) (*Client, error) {
	base, err := url.Parse(apiURL)
	if err != nil || base.Hostname() == "" || (base.Scheme != "https" && base.Scheme != "http") ||
		base.User != nil || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" {
		return nil, errors.New("SHIFTSEC_API_URL must be an HTTP or HTTPS base URL without credentials, query, or fragment")
	}
	if base.Scheme == "http" && !isLoopbackHost(base.Hostname()) {
		return nil, errors.New("SHIFTSEC_API_URL must use HTTPS except for loopback hosts in local tests")
	}
	if token == "" || strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r >= 127 }) {
		return nil, errors.New("a valid collector token is required in SHIFTSEC_TOKEN_FILE or SHIFTSEC_TOKEN")
	}
	var transport http.RoundTripper
	if base.Scheme == "http" {
		direct := http.DefaultTransport.(*http.Transport).Clone()
		direct.Proxy = nil
		dialer := &net.Dialer{
			ControlContext: func(_ context.Context, _, address string, _ syscall.RawConn) error {
				// The dialer supplies the numeric address after resolution and before connecting.
				addr, err := netip.ParseAddrPort(address)
				if err != nil || !addr.Addr().Unmap().IsLoopback() {
					return errNonLoopbackDial
				}
				return nil
			},
		}
		direct.DialContext = dialer.DialContext
		transport = direct
	}
	return &Client{
		base:  base,
		token: token,
		http: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		logger: logger,
		wait:   wait,
	}, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

// SendHeartbeat retries transient failures until delivery or cancellation.
func (c *Client) SendHeartbeat(ctx context.Context, body []byte) error {
	return c.send(ctx, "heartbeat", body)
}

// SendInventory retries transient failures with the original snapshot body.
func (c *Client) SendInventory(ctx context.Context, body []byte) error {
	return c.send(ctx, "inventory", body)
}

func (c *Client) send(ctx context.Context, message string, body []byte) error {
	endpoint := c.base.JoinPath("api/collector", message).String()
	for delay := initialDelay; ; delay = min(delay*2, maxDelay) {
		retry, err := c.post(ctx, endpoint, message, body)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !retry {
			return err
		}
		c.logger.Printf("Collector delivery failed (%v). Retrying in %s.", err, delay)
		if err := c.wait(ctx, delay); err != nil {
			return err
		}
	}
}

func (c *Client) post(ctx context.Context, endpoint, message string, body []byte) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("could not create %s request", message)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return true, fmt.Errorf("%s network request failed", message)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusAccepted {
		return false, nil
	}
	retry := resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode >= 500 && resp.StatusCode < 600)
	return retry, fmt.Errorf("%s returned HTTP %d", message, resp.StatusCode)
}

func wait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
