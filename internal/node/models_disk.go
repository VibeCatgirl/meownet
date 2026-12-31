package node

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"meownet/internal/protocol"
)

type diskModelEntry struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	FileCount int    `json:"file_count"`
	IsDir     bool   `json:"is_dir"`
	Format    string `json:"format"`
	ModTime   string `json:"mod_time"`
	Tracked   bool   `json:"tracked"`
	Running   bool   `json:"running"`
	ModelID   string `json:"model_id,omitempty"`
}

func (a *App) handleListDiskModels(w http.ResponseWriter, _ *http.Request) {
	a.mu.RLock()
	saveDir := a.state.DefaultSaveDir
	models := append([]modelRef(nil), extractModelRefs(a.state.Models)...)
	a.mu.RUnlock()

	rt := a.rt.Status()
	runningPath := ""
	if rt.Running && rt.ModelPath != "" {
		runningPath = normAbsPath(rt.ModelPath)
	}

	entries := make([]diskModelEntry, 0)
	seenPaths := make(map[string]bool)
	var totalBytes int64

	if saveDir != "" {
		dirEntries, err := os.ReadDir(saveDir)
		if err == nil {
			for _, de := range dirEntries {
				fullPath := filepath.Join(saveDir, de.Name())
				normFull := normAbsPath(fullPath)
				info, statErr := de.Info()
				if statErr != nil {
					continue
				}
				var size int64
				fileCount := 1
				format := detectModelFormat(de.Name(), de.IsDir(), fullPath)
				if de.IsDir() {
					size, fileCount = dirSizeAndCount(fullPath)
				} else {
					size = info.Size()
				}
				if format == "" && !de.IsDir() {
					continue
				}

				entry := diskModelEntry{
					Name:      de.Name(),
					Path:      fullPath,
					SizeBytes: size,
					FileCount: fileCount,
					IsDir:     de.IsDir(),
					Format:    format,
					ModTime:   info.ModTime().UTC().Format(time.RFC3339),
				}
				for _, m := range models {
					if sameOrWithinPath(m.normPath, normFull) {
						entry.Tracked = true
						entry.ModelID = m.id
						break
					}
				}
				if runningPath != "" && sameOrWithinPath(runningPath, normFull) {
					entry.Running = true
				}
				seenPaths[normFull] = true
				totalBytes += size
				entries = append(entries, entry)
			}
		}
	}

	// Include tracked models located outside DefaultSaveDir.
	for _, m := range models {
		if m.localPath == "" {
			continue
		}
		target := m.localPath
		normTarget := m.normPath
		alreadyListed := false
		for p := range seenPaths {
			if sameOrWithinPath(normTarget, p) {
				alreadyListed = true
				break
			}
		}
		if alreadyListed {
			continue
		}
		info, err := os.Stat(target)
		if err != nil {
			continue
		}
		size := info.Size()
		fileCount := 1
		if info.IsDir() {
			size, fileCount = dirSizeAndCount(target)
		}
		seenPaths[normTarget] = true
		totalBytes += size
		entries = append(entries, diskModelEntry{
			Name:      filepath.Base(target),
			Path:      target,
			SizeBytes: size,
			FileCount: fileCount,
			IsDir:     info.IsDir(),
			Format:    detectModelFormat(filepath.Base(target), info.IsDir(), target),
			ModTime:   info.ModTime().UTC().Format(time.RFC3339),
			Tracked:   true,
			Running:   runningPath != "" && sameOrWithinPath(runningPath, normTarget),
			ModelID:   m.id,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Running != entries[j].Running {
			return entries[i].Running
		}
		return entries[i].SizeBytes > entries[j].SizeBytes
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"dir":         saveDir,
		"total_bytes": totalBytes,
		"entries":     entries,
	})
}

func (a *App) reconcileModelsWithDisk() bool {
	rt := a.rt.Status()
	a.mu.Lock()
	changed := false
	saveDir := a.state.DefaultSaveDir
	kept := make([]protocol.ModelInfo, 0, len(a.state.Models))
	trackedNorms := make(map[string]bool, len(a.state.Models))

	for _, m := range a.state.Models {
		if m.LocalPath == "" {
			kept = append(kept, m)
			continue
		}
		if rt.Running && rt.ModelID == m.ID {
			kept = append(kept, m)
			trackedNorms[normAbsPath(m.LocalPath)] = true
			continue
		}
		if _, err := os.Stat(m.LocalPath); os.IsNotExist(err) {
			changed = true
			continue
		}
		kept = append(kept, m)
		trackedNorms[normAbsPath(m.LocalPath)] = true
	}

	// Auto-import untracked GGUF models placed manually in DefaultSaveDir.
	if saveDir != "" {
		if entries, err := os.ReadDir(saveDir); err == nil {
			for _, de := range entries {
				if de.IsDir() {
					continue
				}
				fullPath := filepath.Join(saveDir, de.Name())
				normFull := normAbsPath(fullPath)
				lower := strings.ToLower(de.Name())
				if !strings.HasSuffix(lower, ".gguf") {
					continue
				}
				// For split GGUF files, only register shard 00001.
				if strings.Contains(lower, "-of-") && !strings.Contains(lower, "-00001-of-") {
					continue
				}
				if trackedNorms[normFull] {
					continue
				}
				info, statErr := de.Info()
				if statErr != nil {
					continue
				}
				id := strings.TrimSuffix(de.Name(), filepath.Ext(de.Name()))
				kept = append(kept, protocol.ModelInfo{
					ID:        id,
					Filename:  de.Name(),
					Format:    "gguf",
					Quant:     "GGUF",
					SizeBytes: info.Size(),
					LocalPath: fullPath,
					Status:    "ready",
				})
				trackedNorms[normFull] = true
				changed = true
			}
		}
	}

	if changed {
		a.state.Models = kept
		a.saveState()
	}
	a.mu.Unlock()
	if changed {
		go a.syncOpenCodeIfConfigured()
		go a.sendHeartbeatNow()
	}
	return changed
}

func (a *App) handleDeleteDiskModel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		ModelID string `json:"model_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	target := strings.TrimSpace(req.Path)
	modelID := strings.TrimSpace(req.ModelID)

	a.mu.RLock()
	saveDir := a.state.DefaultSaveDir
	normSaveDir := normAbsPath(saveDir)
	tracked := false
	for _, m := range a.state.Models {
		if target == "" && modelID != "" && m.ID == modelID {
			target = m.LocalPath
			tracked = true
			break
		}
		if target != "" && m.LocalPath != "" && normAbsPath(m.LocalPath) == normAbsPath(target) {
			tracked = true
			if modelID == "" {
				modelID = m.ID
			}
			break
		}
	}
	a.mu.RUnlock()

	if target == "" && modelID == "" {
		writeErr(w, http.StatusBadRequest, "path or model_id is required")
		return
	}

	normTarget := normAbsPath(target)
	if normTarget != "" && normTarget == normSaveDir {
		writeErr(w, http.StatusBadRequest, "нельзя удалить корневую папку моделей")
		return
	}

	insideSaveDir := normSaveDir != "" && isStrictlyWithin(normTarget, normSaveDir)
	if target != "" && !insideSaveDir && !tracked {
		writeErr(w, http.StatusForbidden, "удаление разрешено только внутри папки моделей или для известных моделей")
		return
	}

	rt := a.rt.Status()
	if rt.Running && ((modelID != "" && rt.ModelID == modelID) || (rt.ModelPath != "" && normTarget != "" && sameOrWithinPath(normAbsPath(rt.ModelPath), normTarget))) {
		writeErr(w, http.StatusConflict, "модель сейчас запущена — сначала остановите её")
		return
	}

	var freed int64
	if target != "" {
		if info, err := os.Stat(target); err == nil {
			freed = info.Size()
			if info.IsDir() {
				freed, _ = dirSizeAndCount(target)
			}
			if err := os.RemoveAll(target); err != nil {
				writeErr(w, http.StatusInternalServerError, "не удалось удалить: "+err.Error())
				return
			}
		} else if !os.IsNotExist(err) || !tracked {
			writeErr(w, http.StatusNotFound, "файл или папка не найдены")
			return
		}
	}

	// Remove matching tracked entries from node state.
	removedCount := 0
	a.mu.Lock()
	filtered := a.state.Models[:0]
	for _, m := range a.state.Models {
		if (modelID != "" && m.ID == modelID) || (normTarget != "" && m.LocalPath != "" && sameOrWithinPath(normAbsPath(m.LocalPath), normTarget)) {
			removedCount++
			continue
		}
		filtered = append(filtered, m)
	}
	a.state.Models = filtered
	if removedCount > 0 {
		a.saveState()
	}
	a.mu.Unlock()

	if removedCount > 0 {
		go a.syncOpenCodeIfConfigured()
		go a.sendHeartbeatNow()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"path":        target,
		"freed_bytes": freed,
		"removed":     removedCount,
	})
}

type modelRef struct {
	id        string
	localPath string
	normPath  string
}

func extractModelRefs(models []protocol.ModelInfo) []modelRef {
	out := make([]modelRef, 0, len(models))
	for _, m := range models {
		out = append(out, modelRef{
			id:        m.ID,
			localPath: m.LocalPath,
			normPath:  normAbsPath(m.LocalPath),
		})
	}
	return out
}

func normAbsPath(p string) string {
	if p == "" {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = p
	}
	return strings.ToLower(filepath.Clean(abs))
}

func isStrictlyWithin(child, parent string) bool {
	if child == "" || parent == "" || child == parent {
		return false
	}
	sep := string(filepath.Separator)
	if !strings.HasSuffix(parent, sep) {
		parent += sep
	}
	return strings.HasPrefix(child, parent)
}

func sameOrWithinPath(candidate, target string) bool {
	return candidate != "" && target != "" && (candidate == target || isStrictlyWithin(candidate, target))
}

func dirSizeAndCount(dir string) (int64, int) {
	var total int64
	count := 0
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, infoErr := d.Info(); infoErr == nil {
			total += info.Size()
			count++
		}
		return nil
	})
	return total, count
}

func detectModelFormat(name string, isDir bool, fullPath string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".gguf"):
		return "gguf"
	case isDir:
		hasGGUF := false
		_ = filepath.WalkDir(fullPath, func(_ string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if strings.HasSuffix(strings.ToLower(d.Name()), ".gguf") {
				hasGGUF = true
			}
			return nil
		})
		if hasGGUF {
			return "gguf"
		}
		return ""
	default:
		return ""
	}
}
