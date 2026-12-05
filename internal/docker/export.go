package docker

import (
	"context"
	"fmt"
	"io"
	"net/url"
)

// ExportImage streams a local image archive from the Docker Engine.
func (c *Client) ExportImage(ctx context.Context, imageID string, dst io.Writer) error {
	resp, err := get(ctx, c.imageHTTP, "/images/"+url.PathEscape(imageID)+"/get")
	if err != nil {
		return fmt.Errorf("export Docker image: %w", err)
	}
	defer resp.Body.Close()
	if _, err := io.Copy(dst, resp.Body); err != nil {
		return fmt.Errorf("copy Docker image archive: %w", err)
	}
	return nil
}
