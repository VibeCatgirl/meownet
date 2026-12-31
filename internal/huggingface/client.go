// Package huggingface searches Hugging Face GGUF and safetensors models and performs resumable downloads.
package huggingface

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"meownet/internal/protocol"
)

const (
	hfAPIBase    = "https://huggingface.co"
	treeCacheTTL = 15 * time.Minute
)

var (
	quantRegex     = regexp.MustCompile(`(?i)(Q[2-8]_[A-Z0-9_]+|IQ[1-4]_[A-Z0-9_]+|F16|F32|BF16|FP8|INT4|INT8)`)
	splitGGUFRegex = regexp.MustCompile(`(?i)^(.+)-(\d{5})-of-(\d{5})\.gguf$`)
)

type cachedBundle struct {
	files     []protocol.HFFile
	expiresAt time.Time
}

// Client wraps Hugging Face Hub HTTP calls.
type Client struct {
	httpClient *http.Client
	token      string

	cacheMu     sync.RWMutex
	bundleCache map[string]cachedBundle
}

// NewClient creates a Hugging Face client. Token is optional for public models.
func NewClient(token string) *Client {
	return &Client{
		httpClient:  &http.Client{Timeout: 30 * time.Second},
		token:       token,
		bundleCache: make(map[string]cachedBundle),
	}
}

// SearchGGUFModels searches Hugging Face Hub for GGUF repositories sorted by downloads.
func (c *Client) SearchGGUFModels(ctx context.Context, query string, limit int) ([]protocol.HFModel, error) {
	return c.SearchModels(ctx, query, "gguf", limit)
}

// SearchModels searches Hugging Face Hub repositories filtered by format ("gguf", "safetensors", or "all").
func (c *Client) SearchModels(ctx context.Context, query, format string, limit int) ([]protocol.HFModel, error) {
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	format = strings.ToLower(strings.TrimSpace(format))
	if format != "gguf" && format != "safetensors" {
		format = "all"
	}

	params := url.Values{}
	params.Set("sort", "downloads")
	params.Set("direction", "-1")
	params.Set("limit", strconv.Itoa(limit))
	// Only return text-generation LLMs so embeddings/T5/vision models don't pollute the catalog.
	params.Set("pipeline_tag", "text-generation")
	if format == "gguf" {
		params.Set("filter", "gguf")
	} else if format == "safetensors" {
		params.Set("filter", "safetensors")
	}
	if q := strings.TrimSpace(query); q != "" {
		params.Set("search", q)
	}
	u := fmt.Sprintf("%s/api/models?%s", hfAPIBase, params.Encode())

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	c.attachAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("huggingface search: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("huggingface search status %d", resp.StatusCode)
	}

	var raw []struct {
		ID           string   `json:"id"`
		Downloads    int      `json:"downloads"`
		Likes        int      `json:"likes"`
		Tags         []string `json:"tags"`
		LastModified string   `json:"lastModified"`
		PipelineTag  string   `json:"pipeline_tag"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode hf search response: %w", err)
	}

	models := make([]protocol.HFModel, 0, len(raw))
	for _, r := range raw {
		author, name := splitRepoID(r.ID)
		detectedFmt := detectFormatFromTags(r.ID, r.Tags)
		if format == "all" && detectedFmt == "" {
			continue
		}
		if detectedFmt == "" {
			detectedFmt = format
		}
		models = append(models, protocol.HFModel{
			ID:           r.ID,
			Author:       author,
			Name:         name,
			Downloads:    r.Downloads,
			Likes:        r.Likes,
			Tags:         r.Tags,
			LastModified: r.LastModified,
			PipelineTag:  r.PipelineTag,
			Format:       detectedFmt,
		})
	}
	return models, nil
}

// ListGGUFFiles lists downloadable .gguf files inside a Hugging Face repository.
func (c *Client) ListGGUFFiles(ctx context.Context, repoID string) ([]protocol.HFFile, error) {
	all, err := c.ListModelFiles(ctx, repoID)
	if err != nil {
		return nil, err
	}
	var out []protocol.HFFile
	for _, f := range all {
		if f.Format == "gguf" {
			out = append(out, f)
		}
	}
	return out, nil
}

// ListModelFiles recursively lists downloadable .gguf and .safetensors files in a Hugging Face repository.
func (c *Client) ListModelFiles(ctx context.Context, repoID string) ([]protocol.HFFile, error) {
	repoPath := escapeRepoPath(repoID)
	u := fmt.Sprintf("%s/api/models/%s/tree/main?recursive=true", hfAPIBase, repoPath)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	c.attachAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("huggingface tree: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("huggingface tree status %d for %s", resp.StatusCode, repoID)
	}

	var items []struct {
		Type string `json:"type"`
		Path string `json:"path"`
		Size int64  `json:"size"`
		LFS  *struct {
			Size int64 `json:"size"`
		} `json:"lfs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&items); err != nil {
		return nil, fmt.Errorf("decode hf tree: %w", err)
	}

	var files []protocol.HFFile
	for _, it := range items {
		if it.Type != "file" {
			continue
		}
		lower := strings.ToLower(it.Path)
		var format string
		switch {
		case strings.HasSuffix(lower, ".gguf"):
			format = "gguf"
		case strings.HasSuffix(lower, ".safetensors"):
			format = "safetensors"
		default:
			continue
		}
		size := it.Size
		if it.LFS != nil && it.LFS.Size > 0 {
			size = it.LFS.Size
		}
		quant := strings.ToUpper(quantRegex.FindString(it.Path))
		if quant == "" && format == "safetensors" {
			quant = "SAFETENSORS"
		}
		dlURL := fmt.Sprintf("%s/%s/resolve/main/%s?download=true", hfAPIBase, repoPath, escapeRepoPath(it.Path))
		files = append(files, protocol.HFFile{
			Filename:    it.Path,
			SizeBytes:   size,
			Quant:       quant,
			Format:      format,
			DownloadURL: dlURL,
		})
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].Format != files[j].Format {
			return files[i].Format == "gguf"
		}
		if files[i].SizeBytes != files[j].SizeBytes {
			return files[i].SizeBytes < files[j].SizeBytes
		}
		return files[i].Filename < files[j].Filename
	})
	return files, nil
}

// DownloadFile downloads a Hugging Face file to destPath with resume support and progress callbacks.
func (c *Client) DownloadFile(
	ctx context.Context,
	downloadURL string,
	destPath string,
	onProgress func(bytesDone, bytesTotal int64, speedBps float64, etaSec int64),
) error {
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return fmt.Errorf("create target dir: %w", err)
	}

	partPath := destPath + ".part"
	var offset int64
	if st, err := os.Stat(partPath); err == nil {
		offset = st.Size()
	}

	dlClient := &http.Client{
		Timeout: 0, // no total timeout for large model weights
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			// Preserve Accept/User-Agent across CDN redirects, drop auth on cross-host redirects.
			req.Header.Set("User-Agent", "MeowNet-Node/1.0")
			req.Header.Set("Accept", "*/*")
			if offset > 0 && req.Header.Get("Range") == "" {
				req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
			}
			return nil
		},
	}

	doRequest := func(startOffset int64) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
		if err != nil {
			return nil, err
		}
		c.attachAuth(req)
		req.Header.Set("Accept", "*/*")
		if startOffset > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", startOffset))
		}
		return dlClient.Do(req)
	}

	resp, err := doRequest(offset)
	if err != nil {
		return fmt.Errorf("download request failed: %w", err)
	}

	// If partial file range is invalid (e.g. stale/oversized .part), restart cleanly from byte 0.
	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && offset > 0 {
		_ = resp.Body.Close()
		_ = os.Remove(partPath)
		offset = 0
		resp, err = doRequest(0)
		if err != nil {
			return fmt.Errorf("download retry failed: %w", err)
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		bodySnippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		msg := strings.TrimSpace(string(bodySnippet))
		if msg != "" {
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
		}
		return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	flags := os.O_CREATE | os.O_WRONLY
	if resp.StatusCode == http.StatusPartialContent && offset > 0 {
		flags |= os.O_APPEND
	} else {
		offset = 0
		flags |= os.O_TRUNC
	}

	f, err := os.OpenFile(partPath, flags, 0o644)
	if err != nil {
		return fmt.Errorf("open partial file: %w", err)
	}

	total := resp.ContentLength
	if resp.StatusCode == http.StatusPartialContent && total > 0 {
		total += offset
	}
	if crTotal := parseContentRangeTotal(resp.Header.Get("Content-Range")); crTotal > 0 {
		total = crTotal
	}

	buf := make([]byte, 1024*1024) // 1 MiB buffer
	done := offset
	startTime := time.Now()
	lastReport := time.Time{}

	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, wErr := f.Write(buf[:n]); wErr != nil {
				_ = f.Close()
				return fmt.Errorf("write file: %w", wErr)
			}
			done += int64(n)
			now := time.Now()
			if onProgress != nil && (now.Sub(lastReport) >= 150*time.Millisecond || readErr == io.EOF) {
				elapsed := now.Sub(startTime).Seconds()
				if elapsed < 0.01 {
					elapsed = 0.01
				}
				speed := float64(done-offset) / elapsed
				var eta int64
				if speed > 0 && total > done {
					eta = int64(float64(total-done) / speed)
				}
				onProgress(done, total, speed, eta)
				lastReport = now
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			_ = f.Close()
			return fmt.Errorf("read stream: %w", readErr)
		}
	}

	if err := f.Close(); err != nil {
		return err
	}
	if total > 0 && done < total {
		return fmt.Errorf("incomplete download: got %d of %d bytes", done, total)
	}
	if err := os.Remove(destPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("replace existing file: %w", err)
	}
	if err := os.Rename(partPath, destPath); err != nil {
		return fmt.Errorf("finalize model file: %w", err)
	}
	return nil
}

// ListBundleFiles returns all files needed to run a repository locally:
// for safetensors, this includes all weight shards plus tokenizer/config files.
func (c *Client) ListBundleFiles(ctx context.Context, repoID string) ([]protocol.HFFile, error) {
	if cached, ok := c.getCachedBundle(repoID); ok {
		return cached, nil
	}

	repoPath := escapeRepoPath(repoID)
	treeURL := fmt.Sprintf("%s/api/models/%s/tree/main?recursive=true", hfAPIBase, repoPath)
	resp, err := c.getWithRetry(ctx, treeURL)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			var items []struct {
				Type string `json:"type"`
				Path string `json:"path"`
				Size int64  `json:"size"`
				LFS  *struct {
					Size int64 `json:"size"`
				} `json:"lfs"`
			}
			if decErr := json.NewDecoder(resp.Body).Decode(&items); decErr != nil {
				return nil, fmt.Errorf("decode hf tree: %w", decErr)
			}
			files := buildBundleFilesFromTree(repoPath, items)
			c.setCachedBundle(repoID, files)
			return files, nil
		}
		err = fmt.Errorf("huggingface tree status %d for %s", resp.StatusCode, repoID)
	}

	// Fallback to the lightweight repo metadata endpoint if /tree is rate-limited (429) or fails.
	fallbackURL := fmt.Sprintf("%s/api/models/%s?blobs=true", hfAPIBase, repoPath)
	fbResp, fbErr := c.getWithRetry(ctx, fallbackURL)
	if fbErr == nil {
		defer fbResp.Body.Close()
		if fbResp.StatusCode == http.StatusOK {
			var meta struct {
				Siblings []struct {
					RFilename string `json:"rfilename"`
					Size      int64  `json:"size"`
					LFS       *struct {
						Size int64 `json:"size"`
					} `json:"lfs"`
				} `json:"siblings"`
			}
			if decErr := json.NewDecoder(fbResp.Body).Decode(&meta); decErr == nil {
				items := make([]struct {
					Type string `json:"type"`
					Path string `json:"path"`
					Size int64  `json:"size"`
					LFS  *struct {
						Size int64 `json:"size"`
					} `json:"lfs"`
				}, 0, len(meta.Siblings))
				for _, s := range meta.Siblings {
					items = append(items, struct {
						Type string `json:"type"`
						Path string `json:"path"`
						Size int64  `json:"size"`
						LFS  *struct {
							Size int64 `json:"size"`
						} `json:"lfs"`
					}{Type: "file", Path: s.RFilename, Size: s.Size, LFS: s.LFS})
				}
				files := buildBundleFilesFromTree(repoPath, items)
				if len(files) > 0 {
					c.setCachedBundle(repoID, files)
					return files, nil
				}
			}
		}
	}

	return nil, err
}

func buildBundleFilesFromTree(repoPath string, items []struct {
	Type string `json:"type"`
	Path string `json:"path"`
	Size int64  `json:"size"`
	LFS  *struct {
		Size int64 `json:"size"`
	} `json:"lfs"`
}) []protocol.HFFile {
	var files []protocol.HFFile
	for _, it := range items {
		if it.Type != "file" {
			continue
		}
		lower := strings.ToLower(it.Path)
		base := strings.ToLower(filepath.Base(it.Path))
		format := ""
		switch {
		case strings.HasSuffix(lower, ".gguf"):
			format = "gguf"
		case strings.HasSuffix(lower, ".safetensors"):
			format = "safetensors"
		case isSupportConfigFile(base, lower):
			format = "config"
		default:
			continue
		}
		size := it.Size
		if it.LFS != nil && it.LFS.Size > 0 {
			size = it.LFS.Size
		}
		quant := strings.ToUpper(quantRegex.FindString(it.Path))
		if quant == "" && format == "safetensors" {
			quant = "SAFETENSORS"
		}
		dlURL := fmt.Sprintf("%s/%s/resolve/main/%s?download=true", hfAPIBase, repoPath, escapeRepoPath(it.Path))
		files = append(files, protocol.HFFile{
			Filename:    it.Path,
			SizeBytes:   size,
			Quant:       quant,
			Format:      format,
			DownloadURL: dlURL,
		})
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].Format != files[j].Format {
			return files[i].Format < files[j].Format
		}
		if files[i].SizeBytes != files[j].SizeBytes {
			return files[i].SizeBytes < files[j].SizeBytes
		}
		return files[i].Filename < files[j].Filename
	})
	return files
}

func (c *Client) getWithRetry(ctx context.Context, rawURL string) (*http.Response, error) {
	backoffs := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}
	var lastResp *http.Response
	for attempt := 0; attempt <= len(backoffs); attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, err
		}
		c.attachAuth(req)
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusTooManyRequests &&
			resp.StatusCode != http.StatusBadGateway &&
			resp.StatusCode != http.StatusServiceUnavailable &&
			resp.StatusCode != http.StatusGatewayTimeout {
			return resp, nil
		}
		lastResp = resp
		if attempt == len(backoffs) {
			break
		}
		wait := backoffs[attempt]
		if ra := strings.TrimSpace(resp.Header.Get("Retry-After")); ra != "" {
			if sec, convErr := strconv.Atoi(ra); convErr == nil && sec > 0 && sec <= 10 {
				wait = time.Duration(sec) * time.Second
			}
		}
		_ = resp.Body.Close()
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	return lastResp, nil
}

func (c *Client) getCachedBundle(repoID string) ([]protocol.HFFile, bool) {
	c.cacheMu.RLock()
	defer c.cacheMu.RUnlock()
	entry, ok := c.bundleCache[repoID]
	if !ok || time.Now().After(entry.expiresAt) {
		return nil, false
	}
	out := make([]protocol.HFFile, len(entry.files))
	copy(out, entry.files)
	return out, true
}

func (c *Client) setCachedBundle(repoID string, files []protocol.HFFile) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	out := make([]protocol.HFFile, len(files))
	copy(out, files)
	c.bundleCache[repoID] = cachedBundle{
		files:     out,
		expiresAt: time.Now().Add(treeCacheTTL),
	}
}

func isSupportConfigFile(base, lowerPath string) bool {
	if strings.Contains(lowerPath, "/") {
		return false
	}
	switch base {
	case "config.json",
		"generation_config.json",
		"tokenizer.json",
		"tokenizer_config.json",
		"special_tokens_map.json",
		"vocab.json",
		"merges.txt",
		"tokenizer.model",
		"chat_template.jinja",
		"added_tokens.json",
		"model.safetensors.index.json":
		return true
	}
	return strings.HasSuffix(base, ".safetensors.index.json")
}

// PickRecommendedGGUF chooses the best ready-to-run GGUF quantization, preferring Q4_K_M.
// For split GGUF models, it returns the primary first shard (-00001-of-NNNNN.gguf).
func PickRecommendedGGUF(files []protocol.HFFile) (protocol.HFFile, bool) {
	_, primary, ok := PickRecommendedGGUFBundle(files)
	return primary, ok
}

// PickRecommendedGGUFBundle chooses the best GGUF quantization (preferring Q4_K_M)
// and returns all required shard files in order along with the primary shard (-00001-of-NNNNN).
func PickRecommendedGGUFBundle(files []protocol.HFFile) ([]protocol.HFFile, protocol.HFFile, bool) {
	var candidates []protocol.HFFile
	for _, f := range files {
		if f.Format != "gguf" {
			continue
		}
		if strings.Contains(strings.ToLower(f.Filename), "mmproj") {
			continue
		}
		candidates = append(candidates, f)
	}
	if len(candidates) == 0 {
		return nil, protocol.HFFile{}, false
	}

	// Group split shards by base prefix so we pick complete models and always include all parts.
	type ggufGroup struct {
		files   []protocol.HFFile
		primary protocol.HFFile
		quant   string
		totalSz int64
	}
	groupMap := make(map[string]*ggufGroup)
	var groupOrder []string

	for _, f := range candidates {
		key := f.Filename
		if m := splitGGUFRegex.FindStringSubmatch(filepath.Base(f.Filename)); len(m) == 4 {
			dir := filepath.Dir(f.Filename)
			if dir == "." {
				key = strings.ToLower(m[1])
			} else {
				key = strings.ToLower(filepath.ToSlash(dir) + "/" + m[1])
			}
		}
		g, exists := groupMap[key]
		if !exists {
			g = &ggufGroup{quant: f.Quant}
			groupMap[key] = g
			groupOrder = append(groupOrder, key)
		}
		g.files = append(g.files, f)
		g.totalSz += f.SizeBytes
	}

	groups := make([]*ggufGroup, 0, len(groupOrder))
	for _, k := range groupOrder {
		g := groupMap[k]
		sort.Slice(g.files, func(i, j int) bool {
			return g.files[i].Filename < g.files[j].Filename
		})
		g.primary = g.files[0]
		groups = append(groups, g)
	}

	preferred := []string{"Q4_K_M", "Q4_K_S", "Q4_0", "Q5_K_M", "Q5_K_S", "Q3_K_M", "Q8_0", "Q2_K"}
	for _, q := range preferred {
		for _, g := range groups {
			if strings.EqualFold(g.quant, q) || strings.Contains(strings.ToUpper(g.primary.Filename), q) {
				return g.files, g.primary, true
			}
		}
	}

	sort.Slice(groups, func(i, j int) bool {
		return groups[i].totalSz < groups[j].totalSz
	})
	return groups[0].files, groups[0].primary, true
}

// ExpandGGUFShards returns all sibling shards for a selected split GGUF file
// (and ensures primary is the first shard -00001-of-NNNNN.gguf).
func ExpandGGUFShards(allFiles []protocol.HFFile, selected protocol.HFFile) ([]protocol.HFFile, protocol.HFFile) {
	m := splitGGUFRegex.FindStringSubmatch(filepath.Base(selected.Filename))
	if len(m) != 4 {
		return []protocol.HFFile{selected}, selected
	}
	prefix := strings.ToLower(m[1])
	dir := strings.ToLower(filepath.ToSlash(filepath.Dir(selected.Filename)))
	var shards []protocol.HFFile
	for _, f := range allFiles {
		if f.Format != "gguf" {
			continue
		}
		fm := splitGGUFRegex.FindStringSubmatch(filepath.Base(f.Filename))
		if len(fm) != 4 {
			continue
		}
		fDir := strings.ToLower(filepath.ToSlash(filepath.Dir(f.Filename)))
		if fDir == dir && strings.ToLower(fm[1]) == prefix {
			shards = append(shards, f)
		}
	}
	if len(shards) == 0 {
		return []protocol.HFFile{selected}, selected
	}
	sort.Slice(shards, func(i, j int) bool {
		return shards[i].Filename < shards[j].Filename
	})
	return shards, shards[0]
}

// CuratedModels returns popular starter GGUF and safetensors chat/coding models.
func CuratedModels() []protocol.HFModel {
	return []protocol.HFModel{
		{ID: "Qwen/Qwen2.5-1.5B-Instruct-GGUF", Author: "Qwen", Name: "Qwen2.5-1.5B-Instruct-GGUF", Format: "gguf", RecommendedMB: 1100, PipelineTag: "text-generation", Tags: []string{"gguf", "chat", "fast", "recommended"}},
		{ID: "Qwen/Qwen2.5-3B-Instruct-GGUF", Author: "Qwen", Name: "Qwen2.5-3B-Instruct-GGUF", Format: "gguf", RecommendedMB: 2100, PipelineTag: "text-generation", Tags: []string{"gguf", "chat", "recommended"}},
		{ID: "Qwen/Qwen2.5-7B-Instruct-GGUF", Author: "Qwen", Name: "Qwen2.5-7B-Instruct-GGUF", Format: "gguf", RecommendedMB: 4700, PipelineTag: "text-generation", Tags: []string{"gguf", "chat", "popular"}},
		{ID: "Qwen/Qwen2.5-Coder-3B-Instruct-GGUF", Author: "Qwen", Name: "Qwen2.5-Coder-3B-Instruct-GGUF", Format: "gguf", RecommendedMB: 2100, PipelineTag: "text-generation", Tags: []string{"gguf", "coding", "recommended"}},
		{ID: "Qwen/Qwen2.5-Coder-7B-Instruct-GGUF", Author: "Qwen", Name: "Qwen2.5-Coder-7B-Instruct-GGUF", Format: "gguf", RecommendedMB: 4700, PipelineTag: "text-generation", Tags: []string{"gguf", "coding"}},
		{ID: "bartowski/Llama-3.2-3B-Instruct-GGUF", Author: "bartowski", Name: "Llama-3.2-3B-Instruct-GGUF", Format: "gguf", RecommendedMB: 2000, PipelineTag: "text-generation", Tags: []string{"gguf", "chat", "fast"}},
		{ID: "bartowski/gemma-2-2b-it-GGUF", Author: "bartowski", Name: "gemma-2-2b-it-GGUF", Format: "gguf", RecommendedMB: 1700, PipelineTag: "text-generation", Tags: []string{"gguf", "chat", "lightweight"}},
		{ID: "Qwen/Qwen2.5-1.5B-Instruct", Author: "Qwen", Name: "Qwen2.5-1.5B-Instruct", Format: "safetensors", RecommendedMB: 3100, PipelineTag: "text-generation", Tags: []string{"safetensors", "chat", "recommended"}},
	}
}

func (c *Client) attachAuth(req *http.Request) {
	req.Header.Set("User-Agent", "MeowNet-Node/1.0")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
}

func splitRepoID(id string) (author, name string) {
	if parts := strings.SplitN(id, "/", 2); len(parts) == 2 {
		return parts[0], parts[1]
	}
	return "", id
}

// escapeRepoPath URL-escapes each slash-separated path segment while preserving '/'.
func escapeRepoPath(p string) string {
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}

func parseContentRangeTotal(h string) int64 {
	// Format: "bytes 0-99/12345" or "bytes */12345"
	idx := strings.LastIndex(h, "/")
	if idx < 0 || idx+1 >= len(h) {
		return 0
	}
	totalStr := strings.TrimSpace(h[idx+1:])
	if totalStr == "*" {
		return 0
	}
	n, err := strconv.ParseInt(totalStr, 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func detectFormatFromTags(id string, tags []string) string {
	lowerID := strings.ToLower(id)
	if strings.Contains(lowerID, "gguf") {
		return "gguf"
	}
	hasGGUF := false
	hasST := false
	for _, t := range tags {
		lt := strings.ToLower(t)
		if lt == "gguf" {
			hasGGUF = true
		}
		if lt == "safetensors" {
			hasST = true
		}
	}
	if hasGGUF {
		return "gguf"
	}
	if hasST {
		return "safetensors"
	}
	return ""
}
