package agent

import (
	"os"

	"gopkg.in/yaml.v3"

	"github.com/hust-lai/vialync/core/config"
)

// LoadPublicConfig reads only the non-secret config.yaml (device_id, control_plane, ...).
//
// config.Load() also merges secrets.yaml, which is administrator-only under the Windows machine layout and
// root-only on a Linux system install. The tray and the lite status view must still be able to show the device
// code for a standard user, so they fall back to this file instead of degrading to "—".
func LoadPublicConfig() *config.Config {
	path, err := config.ConfigFilePath()
	if err != nil {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var c config.Config
	if yaml.Unmarshal(data, &c) != nil {
		return nil
	}
	return &c
}

// LoadConfigForDisplay returns the best config available to a non-privileged display path: the full config when
// the caller may read the secrets, else the public file, else defaults. The error is the full load's error, for
// logging; a nil config is never returned.
func LoadConfigForDisplay() (*config.Config, error) {
	c, err := config.Load()
	if err == nil {
		return c, nil
	}
	if pub := LoadPublicConfig(); pub != nil {
		return pub, err
	}
	return config.Default(), err
}
