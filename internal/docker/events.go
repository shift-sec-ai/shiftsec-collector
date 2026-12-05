package docker

import (
	"context"
	"encoding/json"
	"net/url"
)

// Event identifies a container lifecycle change.
type Event struct {
	ContainerID string
	Action      string
}

// SubscribeEvents delivers container start, die and destroy events until the
// context ends or the stream closes. The handler runs synchronously.
func (c *Client) SubscribeEvents(ctx context.Context, handle func(Event)) error {
	query := url.Values{
		"filters": {`{"type":["container"],"event":["start","die","destroy"]}`},
	}
	resp, err := c.get(ctx, "/events?"+query.Encode())
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	decoder := json.NewDecoder(resp.Body)
	for {
		var message struct {
			Type   string
			Action string
			Actor  struct{ ID string }
		}
		if err := decoder.Decode(&message); err != nil {
			return err
		}
		if message.Type != "container" {
			continue
		}
		switch message.Action {
		case "start", "die", "destroy":
			handle(Event{ContainerID: message.Actor.ID, Action: message.Action})
		}
	}
}
