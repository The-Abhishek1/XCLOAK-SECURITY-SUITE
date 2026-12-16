package agent

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"xcloak-agent-desktop/config"
)

func authLogCheckpointPath(agentID int, prefix string) string {
	scope := sha256.Sum256([]byte(fmt.Sprintf("%s\n%d", config.ServerURL(), agentID)))
	return filepath.Join(filepath.Dir(tokenPath()), fmt.Sprintf("%s-%x.json", prefix, scope[:12]))
}

func saveAuthLogCheckpoint(path string, checkpoint any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".auth-log-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	err = json.NewEncoder(tmp).Encode(checkpoint)
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err := errors.Join(err, closeErr); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
