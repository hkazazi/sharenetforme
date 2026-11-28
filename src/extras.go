package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// runElevatedPS writes script to a temp .ps1 and runs it through an elevated
// PowerShell (one UAC prompt). It returns as soon as the prompt is answered.
func runElevatedPS(name, script string) error {
	p := filepath.Join(os.TempDir(), name)
	if err := os.WriteFile(p, []byte(script), 0o600); err != nil {
		return err
	}
	inner := fmt.Sprintf("Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File','%s'", p)
	cmd := exec.Command("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-Command", inner)
	hideWindow(cmd)
	return cmd.Start()
}

// handleOpenCert opens the folder that holds the generated certificate.
func (a *App) handleOpenCert(w http.ResponseWriter, r *http.Request) {
	if _, err := ensureCert(); err != nil {
		a.writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	cmd := exec.Command("explorer", "/select,", certPath())
	hideWindow(cmd)
	_ = cmd.Start()
	a.writeJSON(w, map[string]any{"ok": true, "path": certPath()})
}

// handleTrustCert installs the certificate into the Windows root store so this
// PC trusts the HTTPS subscription without a warning.
func (a *App) handleTrustCert(w http.ResponseWriter, r *http.Request) {
	cer, err := certDERPath()
	if err != nil {
		a.writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	script := fmt.Sprintf("certutil -addstore -f Root '%s'\r\n", cer)
	if err := runElevatedPS("sharenet-trust.ps1", script); err != nil {
		a.writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	a.addLog("info", "درخواست نصب گواهی در مخزن ویندوز (تأیید UAC لازم است)")
	a.writeJSON(w, map[string]any{"ok": true})
}

// handleDefender adds an exclusion for this executable; Windows Defender flags
// unsigned local proxy servers as PUA and may remove or block them.
func (a *App) handleDefender(w http.ResponseWriter, r *http.Request) {
	exe, err := os.Executable()
	if err != nil {
		a.writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	dir := filepath.Dir(exe)
	script := strings.Join([]string{
		fmt.Sprintf("Add-MpPreference -ExclusionPath '%s' -ErrorAction SilentlyContinue", exe),
		fmt.Sprintf("Add-MpPreference -ExclusionPath '%s' -ErrorAction SilentlyContinue", dir),
		"Add-MpPreference -ExclusionProcess 'ShareNet.exe' -ErrorAction SilentlyContinue",
		"Add-MpPreference -ExclusionProcess 'ShareNet-dev.exe' -ErrorAction SilentlyContinue",
		"",
	}, "\r\n")
	if err := runElevatedPS("sharenet-defender.ps1", script); err != nil {
		a.writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	a.addLog("warn", "درخواست استثنا در Defender (تأیید UAC لازم است) — اگر فایل قبلاً حذف شده، دوباره دانلود کنید")
	a.writeJSON(w, map[string]any{"ok": true})
}

// certDERPath exports the certificate as DER (.cer) for certutil.
func certDERPath() (string, error) {
	if _, err := ensureCert(); err != nil {
		return "", err
	}
	b, err := os.ReadFile(certPath())
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return "", fmt.Errorf("certificate file is not valid PEM")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return "", err
	}
	out := filepath.Join(certDir(), "sharenet-cert.cer")
	if err := os.WriteFile(out, block.Bytes, 0o644); err != nil {
		return "", err
	}
	return out, nil
}
