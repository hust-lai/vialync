// devices.go: LIST_DEVICES — the account's bound device list with online status.
package goclient

import (
	"context"
	"encoding/json"
	"fmt"

	"google.golang.org/protobuf/proto"

	pb "github.com/hust-lai/vialync/core/proto"
)

// Device is one row of the account device list (exported to Kotlin via gomobile).
type Device struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"` // effective display name: alias over hostname
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	Version      string   `json:"version"`
	Online       bool     `json:"online"`
	Alias        string   `json:"alias"`
	LastSeen     int64    `json:"last_seen"`     // Unix seconds of the last heartbeat (0 = never)
	LastUse      int64    `json:"last_use"`      // Unix seconds of the last connection from this account (0 = never)
	BoundBySelf  bool     `json:"bound_by_self"` // true = auto-bound own device, false = manually bound
	Capabilities []string `json:"capabilities"`  // supported business kinds (ssh/inbox.write/...); empty = old agent
}

// ListDevices fetches the account's devices from the Control Plane.
// Returns an error wrapping errNotLoggedIn when the token is missing/expired.
func (c *Client) ListDevices() ([]*Device, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	conn, err := c.dialCP(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	var out []*Device
	err = writeRead(ctx, conn, pb.MessageType_LIST_DEVICES, &pb.ListDevicesRequest{}, func(env *pb.Envelope) error {
		var list pb.DeviceList
		if err := proto.Unmarshal(env.Payload, &list); err != nil {
			return fmt.Errorf("unmarshal device list: %w", err)
		}
		for _, d := range list.Devices {
			name := d.GetAlias()
			if name == "" {
				name = d.GetDeviceName()
			}
			dv := &Device{
				ID:           d.GetDeviceId(),
				Name:         name,
				OS:           d.GetOs(),
				Arch:         d.GetArch(),
				Version:      d.GetVersion(),
				Online:       d.GetOnline(),
				Alias:        d.GetAlias(),
				LastSeen:     d.GetLastSeenAt(),
				LastUse:      d.GetLastConnectedAt(),
				BoundBySelf:  d.GetBoundBy() == "auto",
				Capabilities: d.GetCapabilities(),
			}
			if dv.Capabilities == nil {
				dv.Capabilities = []string{}
			}
			out = append(out, dv)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListDevicesJSON is the gomobile-bindable form of ListDevices: gobind cannot marshal []*Device
// across JNI, so the list travels as a JSON array string (parsed by the Kotlin bridge).
func (c *Client) ListDevicesJSON() (string, error) {
	devices, err := c.ListDevices()
	if err != nil {
		return "", err
	}
	if devices == nil {
		// json.Marshal(nil) yields "null", which Kotlin's JSONArray parser rejects; an empty
		// account must still produce a valid array document.
		devices = []*Device{}
	}
	data, err := json.Marshal(devices)
	if err != nil {
		return "", fmt.Errorf("marshal devices: %w", err)
	}
	return string(data), nil
}
