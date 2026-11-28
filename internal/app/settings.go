// Package app: compartmentalized UI customization storage (~/.noi-null/ui.json).
// Stores ONLY visual preferences (font, colors, chat wallpaper) — NEVER keys, vaults, or messages.
package app

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// UISettings defines pure cosmetic customization stored separately from identity.vault.
type UISettings struct {
	Preset            string  `json:"preset"`
	BgColor           string  `json:"bgColor"`
	PanelColor        string  `json:"panelColor"`
	AccentColor       string  `json:"accentColor"`
	TextColor         string  `json:"textColor"`
	FontFamily        string  `json:"fontFamily"` // "sans" | "mono" | "rounded" | "serif"
	FontSize          int     `json:"fontSize"`   // 12..17
	BubbleRadius      int     `json:"bubbleRadius"`
	ChatPattern       string  `json:"chatPattern"` // "none" | "grid" | "dots" | "mesh"
	WallpaperPath     string  `json:"wallpaperPath"`
	WallpaperOpacity  float64 `json:"wallpaperOpacity"` // 0.05..0.65
	WallpaperBlur     int     `json:"wallpaperBlur"`    // 0..20
	DisableHistory    bool    `json:"disableHistory"`   // false = encrypted local sessions.enc enabled
}

func DefaultUISettings() UISettings {
	return UISettings{
		Preset:           "obsidian",
		BgColor:          "#0d0f16",
		PanelColor:       "#11141e",
		AccentColor:      "#8b7cf6",
		TextColor:        "#edf0f7",
		FontFamily:       "sans",
		FontSize:         14,
		BubbleRadius:     13,
		ChatPattern:      "mesh",
		WallpaperPath:    "",
		WallpaperOpacity: 0.24,
		WallpaperBlur:    6,
	}
}

var hexColorRe = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func sanitizeHex(val, fallback string) string {
	val = strings.TrimSpace(val)
	if hexColorRe.MatchString(val) {
		return strings.ToLower(val)
	}
	return fallback
}

func sanitizeSettings(in UISettings) UISettings {
	def := DefaultUISettings()
	out := in
	out.BgColor = sanitizeHex(in.BgColor, def.BgColor)
	out.PanelColor = sanitizeHex(in.PanelColor, def.PanelColor)
	out.AccentColor = sanitizeHex(in.AccentColor, def.AccentColor)
	out.TextColor = sanitizeHex(in.TextColor, def.TextColor)

	switch in.FontFamily {
	case "sans", "mono", "rounded", "serif":
	default:
		out.FontFamily = def.FontFamily
	}
	if out.FontSize < 12 || out.FontSize > 17 {
		out.FontSize = def.FontSize
	}
	if out.BubbleRadius < 4 || out.BubbleRadius > 18 {
		out.BubbleRadius = def.BubbleRadius
	}
	switch in.ChatPattern {
	case "none", "grid", "dots", "mesh":
	default:
		out.ChatPattern = def.ChatPattern
	}
	if out.WallpaperOpacity < 0.05 || out.WallpaperOpacity > 0.70 {
		out.WallpaperOpacity = def.WallpaperOpacity
	}
	if out.WallpaperBlur < 0 || out.WallpaperBlur > 20 {
		out.WallpaperBlur = def.WallpaperBlur
	}
	return out
}

func uiSettingsPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "ui.json"
	}
	return filepath.Join(home, ".noi-null", "ui.json")
}

// LoadUISettings reads ~/.noi-null/ui.json (falls back cleanly to defaults).
func (s *Service) LoadUISettings() UISettings {
	raw, err := os.ReadFile(uiSettingsPath())
	if err != nil {
		return DefaultUISettings()
	}
	var cfg UISettings
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return DefaultUISettings()
	}
	return sanitizeSettings(cfg)
}

// SaveUISettings validates and writes visual settings strictly to ~/.noi-null/ui.json.
func (s *Service) SaveUISettings(cfg UISettings) (UISettings, error) {
	clean := sanitizeSettings(cfg)
	path := uiSettingsPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return clean, err
	}
	raw, err := json.MarshalIndent(clean, "", "  ")
	if err != nil {
		return clean, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return clean, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return clean, err
	}
	if clean.DisableHistory {
		s.mu.RLock()
		vp := s.vaultPath
		s.mu.RUnlock()
		DestroyEncryptedStore(vp)
	}
	return clean, nil
}

// ReadWallpaperDataURL safely reads a local image file (<= 8 MiB) as a data URL for chat background rendering.
func (s *Service) ReadWallpaperDataURL(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.Size() > 8*1024*1024 {
		return "", errors.New("wallpaper image must be <= 8 MiB")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	mime := http.DetectContentType(raw)
	if !strings.HasPrefix(mime, "image/") {
		return "", errors.New("selected file is not an image")
	}
	return "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(raw), nil
}

// ReadOmarchyTheme reads the active Omarchy Linux theme (colors.toml + prism-glow.json) for 1-click sync.
func (s *Service) ReadOmarchyTheme() (UISettings, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return DefaultUISettings(), err
	}
	stateDir := filepath.Join(home, ".local", "state", "omarchy")
	tomlPath := filepath.Join(stateDir, "current", "theme", "colors.toml")
	raw, err := os.ReadFile(tomlPath)
	if err != nil {
		return DefaultUISettings(), errors.New("Omarchy theme not detected on this system")
	}

	colors := map[string]string{}
	lineRe := regexp.MustCompile(`^\s*([a-zA-Z0-9_]+)\s*=\s*"(#[0-9A-Fa-f]{6})"`)
	for _, line := range strings.Split(string(raw), "\n") {
		if m := lineRe.FindStringSubmatch(line); len(m) == 3 {
			colors[m[1]] = m[2]
		}
	}

	cfg := s.LoadUISettings()
	cfg.Preset = "omarchy"
	if v, ok := colors["darker_background"]; ok {
		cfg.BgColor = v
	} else if v, ok := colors["background"]; ok {
		cfg.BgColor = v
	}
	if v, ok := colors["background"]; ok {
		cfg.PanelColor = v
	}
	if v, ok := colors["accent"]; ok {
		cfg.AccentColor = v
	}
	if v, ok := colors["foreground"]; ok {
		cfg.TextColor = v
	}

	// If active theme is allback-prism, grab the live wallpaper RGB accent!
	if nameBytes, err := os.ReadFile(filepath.Join(stateDir, "current", "theme.name")); err == nil {
		if strings.TrimSpace(strings.ToLower(string(nameBytes))) == "allback-prism" {
			if glowBytes, err := os.ReadFile(filepath.Join(stateDir, "prism-glow.json")); err == nil {
				var g struct {
					Primary string `json:"primary"`
				}
				if json.Unmarshal(glowBytes, &g) == nil && hexColorRe.MatchString(g.Primary) {
					cfg.AccentColor = g.Primary
				}
			}
		}
	}

	return sanitizeSettings(cfg), nil
}
