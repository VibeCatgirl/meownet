package node

import (
	"bytes"
	"errors"
	"os/exec"
	"runtime"
	"strings"
)

// pickDirectory opens a native OS folder selection dialog when available.
func pickDirectory(defaultDir string) (string, error) {
	switch runtime.GOOS {
	case "windows":
		script := `Add-Type -AssemblyName System.Windows.Forms; $f = New-Object System.Windows.Forms.FolderBrowserDialog; $f.Description = 'Выберите папку для скачивания модели'; if ($f.ShowDialog() -eq 'OK') { $f.SelectedPath }`
		cmd := exec.Command("powershell", "-NoProfile", "-STA", "-Command", script)
		var out bytes.Buffer
		cmd.Stdout = &out
		if err := cmd.Run(); err != nil {
			return "", err
		}
		res := strings.TrimSpace(out.String())
		if res == "" {
			return "", errors.New("cancelled")
		}
		return res, nil

	case "darwin":
		cmd := exec.Command("osascript", "-e", `POSIX path of (choose folder with prompt "Выберите папку для скачивания модели")`)
		var out bytes.Buffer
		cmd.Stdout = &out
		if err := cmd.Run(); err != nil {
			return "", err
		}
		res := strings.TrimSpace(out.String())
		if res == "" {
			return "", errors.New("cancelled")
		}
		return res, nil

	default:
		if p, err := exec.LookPath("zenity"); err == nil {
			cmd := exec.Command(p, "--file-selection", "--directory", "--title=Select model folder")
			var out bytes.Buffer
			cmd.Stdout = &out
			if err := cmd.Run(); err == nil {
				if res := strings.TrimSpace(out.String()); res != "" {
					return res, nil
				}
			}
		}
		if p, err := exec.LookPath("kdialog"); err == nil {
			cmd := exec.Command(p, "--getexistingdirectory", defaultDir)
			var out bytes.Buffer
			cmd.Stdout = &out
			if err := cmd.Run(); err == nil {
				if res := strings.TrimSpace(out.String()); res != "" {
					return res, nil
				}
			}
		}
		return "", errors.New("native folder picker unavailable — enter path manually")
	}
}

// OpenBrowser opens the node web UI in the user's default browser.
func OpenBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}
