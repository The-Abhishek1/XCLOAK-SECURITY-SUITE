package agent

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"

	"xcloak-agent-desktop/models"
)

const maxCollectFileSize = 25 * 1024 * 1024 // 25 MiB cap before base64 encoding

type CollectFilePayload struct {
	Path string `json:"path"`
}

// readCollectFileSafely validates and reads a regular file without following
// symlinks or touching pseudo-filesystems, enforcing the 25 MiB cap.
func readCollectFileSafely(path string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("empty file path")
	}
	cleanPath := filepath.Clean(path)
	if isPseudoFSPath(cleanPath) {
		return nil, fmt.Errorf("refusing pseudo-filesystem path: %s", cleanPath)
	}

	f, fi, err := openRegularFileNoFollow(cleanPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if fi.Size() > maxCollectFileSize {
		return nil, fmt.Errorf("file size %d exceeds maximum collect limit (%d bytes)", fi.Size(), maxCollectFileSize)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxCollectFileSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxCollectFileSize {
		return nil, fmt.Errorf("file exceeded maximum collect limit (%d bytes)", maxCollectFileSize)
	}
	return data, nil
}

func CollectFile(task models.AgentTask) {
	var payload CollectFilePayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return
	}

	data, err := readCollectFileSafely(payload.Path)
	if err != nil {
		fmt.Printf("[collect_file] refused/failed %q: %v\n", payload.Path, err)
		return
	}

	upload := models.FileUpload{
		AgentID:      task.AgentID,
		OriginalPath: payload.Path,
		FileName:     filepath.Base(payload.Path),
		Content:      base64.StdEncoding.EncodeToString(data),
	}

	body, _ := json.Marshal(upload)

	resp, err := authPost("/api/agents/file", body)
	if err != nil {
		println("Failed sending collected file")
		return
	}
	defer resp.Body.Close()

	println("Collected:", payload.Path)
}
