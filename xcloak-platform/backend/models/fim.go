package models

import "time"

type FIMBaseline struct {
	ID        int        `json:"id"`
	AgentID   int        `json:"agent_id"`
	FilePath  string     `json:"file_path"`
	SHA256    string     `json:"sha256_hash"`
	FileSize  int64      `json:"file_size"`
	FileMode  string     `json:"file_mode,omitempty"`
	FileUID   int64      `json:"file_uid"`
	FileGID   int64      `json:"file_gid"`
	ModTime   *time.Time `json:"mod_time,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

type FIMAlert struct {
	ID          int        `json:"id"`
	AgentID     int        `json:"agent_id"`
	FilePath    string     `json:"file_path"`
	ChangeType  string     `json:"change_type"` // modified, permission_change, deleted, created
	OldHash     string     `json:"old_hash"`
	NewHash     string     `json:"new_hash"`
	OldMode     string     `json:"old_mode,omitempty"`
	NewMode     string     `json:"new_mode,omitempty"`
	OldUID      int64      `json:"old_uid"`
	NewUID      int64      `json:"new_uid"`
	OldGID      int64      `json:"old_gid"`
	NewGID      int64      `json:"new_gid"`
	NewFileSize int64      `json:"new_file_size"`
	NewModTime  *time.Time `json:"new_mod_time,omitempty"`
	ReviewState string     `json:"review_state"`
	CreatedAt   time.Time  `json:"created_at"`
}

// FIMScanPayload is sent from the agent after scanning watched paths.
// WatchPaths is the scope the agent was asked to scan this run (default list,
// or a custom override) — used to tell real deletions apart from paths that
// simply fell outside a scoped scan.
type FIMScanPayload struct {
	AgentID       int            `json:"agent_id"`
	Files         []FIMFileEntry `json:"files"`
	WatchPaths    []string       `json:"watch_paths"`
	CompletePaths *[]string      `json:"complete_paths,omitempty"`
	ExcludedPaths []string       `json:"excluded_paths,omitempty"`
	SkipDeletion  bool           `json:"skip_deletion,omitempty"`
}

type FIMFileEntry struct {
	FilePath string     `json:"file_path"`
	SHA256   string     `json:"sha256_hash"`
	FileSize int64      `json:"file_size"`
	Mode     string     `json:"mode,omitempty"`
	UID      int64      `json:"uid,omitempty"`
	GID      int64      `json:"gid,omitempty"`
	ModTime  *time.Time `json:"mod_time,omitempty"`
}

type FIMScanReceipt struct {
	BaselineInitialized bool      `json:"baseline_initialized"`
	ReceivedAt          time.Time `json:"received_at"`
	Files               int       `json:"files"`
	WatchedRoots        int       `json:"watched_roots"`
	CheckedRoots        int       `json:"checked_roots"`
	ExcludedPaths       int       `json:"excluded_paths"`
	Coverage            string    `json:"coverage"`
}

type FIMBaselineView struct {
	Alerts []FIMAlert      `json:"alerts"`
	Files  []FIMBaseline   `json:"files"`
	Scan   *FIMScanReceipt `json:"scan"`
}
