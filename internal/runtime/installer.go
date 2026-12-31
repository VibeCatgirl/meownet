package runtime

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const llamaReleasesAPI = "https://api.github.com/repos/ggml-org/llama.cpp/releases?per_page=10"

// InstallProgress tracks automatic download and extraction of llama-server.
type InstallProgress struct {
	Active     bool    `json:"active"`
	Status     string  `json:"status"` // idle, checking, downloading, extracting, installed, failed
	AssetName  string  `json:"asset_name,omitempty"`
	TargetDir  string  `json:"target_dir,omitempty"`
	BytesDone  int64   `json:"bytes_done"`
	BytesTotal int64   `json:"bytes_total"`
	Percent    float64 `json:"percent"`
	SpeedBps   float64 `json:"speed_bps"`
	Error      string  `json:"error,omitempty"`
}

type ghRelease struct {
	TagName string    `json:"tag_name"`
	Assets  []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

// AppDir returns the directory containing the running executable.
func AppDir() string {
	exe, err := os.Executable()
	if err != nil {
		dir, _ := os.Getwd()
		return dir
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return filepath.Dir(exe)
}

func serverBinaryName() string {
	if runtime.GOOS == "windows" {
		return "llama-server.exe"
	}
	return "llama-server"
}

func desiredAssetSuffixes() []string {
	switch runtime.GOOS {
	case "windows":
		if runtime.GOARCH == "arm64" {
			return []string{"-bin-win-vulkan-arm64.zip", "-bin-win-cpu-arm64.zip"}
		}
		return []string{"-bin-win-vulkan-x64.zip", "-bin-win-cpu-x64.zip"}
	case "linux":
		if runtime.GOARCH == "arm64" {
			if _, err := os.Stat("/system/build.prop"); err == nil {
				return []string{"-bin-android-arm64.tar.gz", "-bin-ubuntu-arm64.tar.gz"}
			}
			return []string{"-bin-ubuntu-vulkan-arm64.tar.gz", "-bin-ubuntu-arm64.tar.gz"}
		}
		return []string{"-bin-ubuntu-vulkan-x64.tar.gz", "-bin-ubuntu-x64.tar.gz"}
	case "darwin":
		if runtime.GOARCH == "arm64" {
			return []string{"-bin-macos-arm64.tar.gz"}
		}
		return []string{"-bin-macos-x64.tar.gz"}
	default:
		return nil
	}
}

func findReleaseAsset(ctx context.Context) (*ghAsset, string, error) {
	suffixes := desiredAssetSuffixes()
	if len(suffixes) == 0 {
		return nil, "", fmt.Errorf("unsupported platform %s/%s for auto-download", runtime.GOOS, runtime.GOARCH)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, llamaReleasesAPI, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "MeowNet-Node/1.0")
	req.Header.Set("Accept", "application/vnd.github+json")

	client := &http.Client{Timeout: 25 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("fetch llama.cpp releases: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("github releases API returned status %d", resp.StatusCode)
	}

	var releases []ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&releases); err != nil {
		return nil, "", fmt.Errorf("decode releases JSON: %w", err)
	}

	for _, rel := range releases {
		for _, suffix := range suffixes {
			for i := range rel.Assets {
				a := &rel.Assets[i]
				if strings.HasPrefix(a.Name, "llama-") &&
					strings.HasSuffix(a.Name, suffix) &&
					!strings.Contains(a.Name, "cudart") {
					return a, rel.TagName, nil
				}
			}
		}
	}
	return nil, "", fmt.Errorf("no matching llama-server binary found for %s/%s", runtime.GOOS, runtime.GOARCH)
}

func downloadToFile(
	ctx context.Context,
	url string,
	destPath string,
	expectedSize int64,
	onProgress func(done, total int64, speed float64),
) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "MeowNet-Node/1.0")

	client := &http.Client{Timeout: 0}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download llama.cpp archive: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download returned status %d", resp.StatusCode)
	}

	total := resp.ContentLength
	if total <= 0 {
		total = expectedSize
	}

	out, err := os.Create(destPath)
	if err != nil {
		return err
	}

	buf := make([]byte, 512*1024)
	var done int64
	start := time.Now()
	lastReport := time.Time{}

	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, wErr := out.Write(buf[:n]); wErr != nil {
				_ = out.Close()
				return wErr
			}
			done += int64(n)
			now := time.Now()
			if onProgress != nil && (now.Sub(lastReport) >= 120*time.Millisecond || readErr == io.EOF) {
				elapsed := now.Sub(start).Seconds()
				if elapsed < 0.01 {
					elapsed = 0.01
				}
				onProgress(done, total, float64(done)/elapsed)
				lastReport = now
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			_ = out.Close()
			return readErr
		}
	}
	return out.Close()
}

// extractArchive extracts llama-server and its sibling shared libraries directly into targetDir.
func extractArchive(archivePath, targetDir string) (string, error) {
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return "", err
	}
	var binPath string
	var err error
	if strings.HasSuffix(archivePath, ".zip") {
		binPath, err = extractZipFlat(archivePath, targetDir)
	} else {
		binPath, err = extractTarGzFlat(archivePath, targetDir)
	}
	if err != nil {
		return "", err
	}
	if binPath == "" {
		return "", errors.New("archive did not contain llama-server binary")
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(binPath, 0o755)
		for _, rpcName := range []string{"ggml-rpc-server", "rpc-server"} {
			rpcPath := filepath.Join(targetDir, rpcName)
			if _, statErr := os.Stat(rpcPath); statErr == nil {
				_ = os.Chmod(rpcPath, 0o755)
			}
		}
	}
	return binPath, nil
}

// DetectGPUBackend reports the GPU backend library present alongside llama-server.
func DetectGPUBackend(dir string) string {
	if dir == "" {
		dir = AppDir()
	}
	checks := []struct {
		name    string
		backend string
	}{
		{"ggml-cuda.dll", "cuda"},
		{"libggml-cuda.so", "cuda"},
		{"ggml-vulkan.dll", "vulkan"},
		{"libggml-vulkan.so", "vulkan"},
		{"ggml-hip.dll", "rocm"},
		{"libggml-hip.so", "rocm"},
		{"ggml-metal.dylib", "metal"},
	}
	for _, c := range checks {
		if st, err := os.Stat(filepath.Join(dir, c.name)); err == nil && !st.IsDir() {
			return c.backend
		}
	}
	return "cpu"
}

func shouldExtractFile(name string) bool {
	base := strings.ToLower(filepath.Base(name))
	if base == "" || base == "." {
		return false
	}
	if base == "llama-server" || base == "llama-server.exe" ||
		base == "ggml-rpc-server" || base == "ggml-rpc-server.exe" ||
		base == "rpc-server" || base == "rpc-server.exe" {
		return true
	}
	if strings.HasSuffix(base, ".dll") || strings.Contains(base, ".so") || strings.HasSuffix(base, ".dylib") {
		return true
	}
	return false
}

func extractZipFlat(archivePath, targetDir string) (string, error) {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return "", err
	}
	defer zr.Close()

	want := strings.ToLower(serverBinaryName())
	var foundBin string

	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !shouldExtractFile(f.Name) {
			continue
		}
		base := filepath.Base(f.Name)
		outPath := filepath.Join(targetDir, base)

		src, err := f.Open()
		if err != nil {
			return "", err
		}
		dst, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			_ = src.Close()
			return "", err
		}
		_, copyErr := io.Copy(dst, src)
		_ = src.Close()
		closeErr := dst.Close()
		if copyErr != nil {
			return "", copyErr
		}
		if closeErr != nil {
			return "", closeErr
		}
		if strings.ToLower(base) == want {
			foundBin = outPath
		}
	}
	return foundBin, nil
}

func extractTarGzFlat(archivePath, targetDir string) (string, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	want := strings.ToLower(serverBinaryName())
	var foundBin string

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
		if !shouldExtractFile(hdr.Name) {
			continue
		}
		base := filepath.Base(hdr.Name)
		outPath := filepath.Join(targetDir, base)

		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			dst, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, hdr.FileInfo().Mode()|0o111)
			if err != nil {
				return "", err
			}
			_, copyErr := io.Copy(dst, tr)
			closeErr := dst.Close()
			if copyErr != nil {
				return "", copyErr
			}
			if closeErr != nil {
				return "", closeErr
			}
			if strings.ToLower(base) == want {
				foundBin = outPath
			}
		case tar.TypeSymlink:
			_ = os.Remove(outPath)
			_ = os.Symlink(filepath.Base(hdr.Linkname), outPath)
		}
	}
	return foundBin, nil
}
