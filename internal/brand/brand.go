// Package brand holds what is needed to customize the look of the sign-in and administration pages: colour
// schemes, the built-in logo and favicon icons, colour arithmetic, the stylesheet and image validation.
package brand

import (
	"bytes"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"nativesso/internal/domain"
)

// Defaults are the built-in colours of the interface.
var Defaults = Scheme{ID: "indigo", Name: "Indigo (default)", Accent: "#776cff", Colors: domain.BrandColors{
	Background: "#090b12", Surface: "#111521", Text: "#e7eaf2", BackgroundLight: "#f4f5f7", SurfaceLight: "#ffffff", TextLight: "#1a1e2e"}}

// Scheme is a named colour combination: an accent plus surface colours for the dark and the light theme.
type Scheme struct {
	ID, Name, Accent string
	Colors           domain.BrandColors
}

func scheme(id, name, accent, bg, surface, text, bgl, surfacel, textl string) Scheme {
	return Scheme{ID: id, Name: name, Accent: accent, Colors: domain.BrandColors{Background: bg, Surface: surface, Text: text, BackgroundLight: bgl, SurfaceLight: surfacel, TextLight: textl}}
}

// Schemes lists the colour presets, the default first.
func Schemes() []Scheme {
	return []Scheme{
		Defaults,
		scheme("ocean", "Ocean", "#0ea5e9", "#06121c", "#0c1c2a", "#e6f1f8", "#eef6fb", "#ffffff", "#0f2433"),
		scheme("forest", "Forest", "#22a06b", "#07130e", "#0d1f17", "#e5f2ea", "#eef7f1", "#ffffff", "#12281d"),
		scheme("sunset", "Sunset", "#f97316", "#140b07", "#221510", "#f6ebe4", "#fdf4ee", "#ffffff", "#2b1810"),
		scheme("rose", "Rose", "#e11d6c", "#14070d", "#220e18", "#f7e8ef", "#fdf0f5", "#ffffff", "#2b101d"),
		scheme("amethyst", "Amethyst", "#a855f7", "#0e0816", "#190f26", "#efe8f8", "#f7f1fd", "#ffffff", "#22112f"),
		scheme("amber", "Amber", "#e0a800", "#121008", "#1d1a0e", "#f3efe0", "#fbf7e9", "#ffffff", "#2a2410"),
		scheme("graphite", "Graphite", "#94a3b8", "#0b0c0e", "#15171a", "#e8eaed", "#f2f3f5", "#ffffff", "#1b1d21"),
	}
}

// FindScheme returns the preset with the given id.
func FindScheme(id string) (Scheme, bool) {
	for _, s := range Schemes() {
		if s.ID == id {
			return s, true
		}
	}
	return Scheme{}, false
}

var colorPattern = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// ValidColor reports whether s is #rrggbb.
func ValidColor(s string) bool { return colorPattern.MatchString(s) }

func parse(c string) (r, g, b float64) {
	v, _ := strconv.ParseUint(c[1:], 16, 32)
	return float64(v >> 16 & 255), float64(v >> 8 & 255), float64(v & 255)
}

// Mix blends a toward b by t (0 = a, 1 = b).
func Mix(a, b string, t float64) string {
	ar, ag, ab := parse(a)
	br, bg, bb := parse(b)
	f := func(x, y float64) int { return int(x + (y-x)*t + 0.5) }
	return fmt.Sprintf("#%02x%02x%02x", f(ar, br), f(ag, bg), f(ab, bb))
}

// OnAccent returns the text colour that stays readable on the accent colour.
func OnAccent(accent string) string {
	r, g, b := parse(accent)
	lum := (0.2126*lin(r) + 0.7152*lin(g) + 0.0722*lin(b))
	if lum > 0.4 {
		return "#111111"
	}
	return "#ffffff"
}

func lin(c float64) float64 {
	c /= 255
	if c <= 0.03928 {
		return c / 12.92
	}
	return math.Pow((c+0.055)/1.055, 2.4)
}

// withDefaults fills empty colours from the defaults of that theme.
func withDefaults(c domain.BrandColors) domain.BrandColors {
	d := Defaults.Colors
	pick := func(v, def string) string {
		if v == "" {
			return def
		}
		return v
	}
	return domain.BrandColors{Background: pick(c.Background, d.Background), Surface: pick(c.Surface, d.Surface), Text: pick(c.Text, d.Text),
		BackgroundLight: pick(c.BackgroundLight, d.BackgroundLight), SurfaceLight: pick(c.SurfaceLight, d.SurfaceLight), TextLight: pick(c.TextLight, d.TextLight)}
}

// CSS returns the stylesheet that applies a brand on top of the built-in one. Every colour was validated as
// #rrggbb when the profile was saved, and the version is digits only, so both are safe to place in a stylesheet.
func CSS(b domain.Brand) string {
	var s strings.Builder
	fmt.Fprintf(&s, ":root{--accent:%s}.brand,.logo span{background:linear-gradient(135deg,%s,%s)}\n", b.Accent, b.Accent, b.Accent)
	if on := OnAccent(b.Accent); on != "#ffffff" {
		fmt.Fprintf(&s, "button{color:%s}\n", on)
	}
	if b.Logo != "" {
		v := ""
		if b.Version != "" {
			v = "?v=" + b.Version
		}
		fmt.Fprintf(&s, ".brand,.logo span{background:url(/brand/logo%s) center/contain no-repeat;color:transparent}\n", v)
	}
	c := b.Colors
	if c.Background != "" || c.Surface != "" || c.Text != "" {
		c = withDefaults(c)
		head := mix2(c.Background, c.Surface)
		line, muted := Mix(c.Surface, c.Text, 0.16), Mix(c.Background, c.Text, 0.55)
		fmt.Fprintf(&s, ":root{color:%s;background:%s;--panel:%s;--line:%s;--muted:%s}\n", c.Text, c.Background, c.Surface, line, muted)
		fmt.Fprintf(&s, "body{background:radial-gradient(circle at 15%% 0,%s 0,transparent 32%%),%s;color:%s}\n", Mix(c.Background, b.Accent, 0.2), c.Background, c.Text)
		fmt.Fprintf(&s, "header,aside{background:%s}\n.card{background:%s;border-color:%s}\n", head, c.Surface, line)
		fmt.Fprintf(&s, "input,select,textarea{background:%s;border-color:%s;color:%s}\n", c.Background, Mix(c.Surface, c.Text, 0.22), c.Text)
		fmt.Fprintf(&s, "aside a{color:%s}\nth,aside strong,td small,.card small{color:%s}\n", Mix(c.Text, c.Background, 0.25), muted)
	}
	if c = b.Colors; c.BackgroundLight != "" || c.SurfaceLight != "" || c.TextLight != "" {
		c = withDefaults(c)
		line, muted := Mix(c.SurfaceLight, c.TextLight, 0.14), Mix(c.BackgroundLight, c.TextLight, 0.5)
		const t = `html[data-theme="light"]`
		fmt.Fprintf(&s, "%s{--panel:%s;--line:%s;--muted:%s}\n", t, c.SurfaceLight, line, muted)
		fmt.Fprintf(&s, "%[1]s body{background:%[2]s;color:%[3]s}\n", t, c.BackgroundLight, c.TextLight)
		fmt.Fprintf(&s, "%[1]s header,%[1]s aside{background:%[2]s;border-color:%[3]s}\n", t, c.SurfaceLight, line)
		fmt.Fprintf(&s, "%[1]s .panel,%[1]s .card{background:%[2]s;border-color:%[3]s}\n", t, c.SurfaceLight, line)
		fmt.Fprintf(&s, "%[1]s input,%[1]s select,%[1]s textarea{background:%[2]s;border-color:%[3]s;color:%[4]s}\n", t, c.SurfaceLight, Mix(c.SurfaceLight, c.TextLight, 0.22), c.TextLight)
		fmt.Fprintf(&s, "%[1]s th,%[1]s td{border-bottom-color:%[2]s}\n%[1]s aside a{color:%[3]s}\n%[1]s th,%[1]s aside strong,%[1]s td small,%[1]s .card small{color:%[4]s}\n", t, line, Mix(c.TextLight, c.SurfaceLight, 0.2), muted)
	}
	return s.String()
}

func mix2(a, b string) string { return Mix(a, b, 0.5) }

// ---- images ----

// MaxImageSize bounds an uploaded logo or favicon.
const MaxImageSize = 256 << 10

var scriptyPattern = regexp.MustCompile(`(?i)<script|<foreignobject|<iframe|<embed|<object|<!entity|javascript:|\son[a-z]+\s*=|data:text/html`)

// SniffImage identifies an uploaded image by its content, never by its file name, and refuses anything else.
// SVG is accepted only when it carries no script, so it stays harmless even when opened directly.
func SniffImage(data []byte) (string, error) {
	if len(data) == 0 {
		return "", fmt.Errorf("the image file is empty")
	}
	if len(data) > MaxImageSize {
		return "", fmt.Errorf("images are limited to %d KB", MaxImageSize>>10)
	}
	switch {
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		return "image/png", nil
	case bytes.HasPrefix(data, []byte("\xff\xd8\xff")):
		return "image/jpeg", nil
	case bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a")):
		return "image/gif", nil
	case len(data) > 12 && bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")):
		return "image/webp", nil
	case bytes.HasPrefix(data, []byte("\x00\x00\x01\x00")):
		return "image/x-icon", nil
	}
	head := strings.ToLower(strings.TrimLeft(strings.TrimPrefix(string(data[:min(len(data), 512)]), "\ufeff"), " \t\r\n"))
	if strings.HasPrefix(head, "<svg") || (strings.HasPrefix(head, "<?xml") && strings.Contains(strings.ToLower(string(data)), "<svg")) {
		if scriptyPattern.Match(data) {
			return "", fmt.Errorf("the SVG contains scripts or active content; export a plain SVG")
		}
		return "image/svg+xml", nil
	}
	return "", fmt.Errorf("unsupported image: use PNG, JPEG, GIF, WebP, ICO or a plain SVG")
}

// ---- built-in icons ----

// Icon is a built-in logo and favicon shape.
type Icon struct{ ID, Name, Glyph string }

// Icons lists the built-in marks. Glyphs are drawn on a 64x64 canvas with a white stroke.
func Icons() []Icon {
	return []Icon{
		{"shield", "Shield", `<path d="M32 11 50 18v13c0 12-8 20-18 24-10-4-18-12-18-24V18z"/><path d="m24 32 6 6 11-12"/>`},
		{"key", "Key", `<circle cx="22" cy="32" r="8"/><path d="M30 32h22M44 32v8M51 32v6"/>`},
		{"lock", "Lock", `<rect x="17" y="29" width="30" height="21" rx="4"/><path d="M24 29v-6a8 8 0 0 1 16 0v6"/><circle cx="32" cy="39" r="2"/>`},
		{"fingerprint", "Fingerprint", `<path d="M17 38a15 15 0 0 1 30 0"/><path d="M23 42a9 9 0 0 1 18 0"/><path d="M29 46a3 3 0 0 1 6 0"/><path d="M32 14a20 20 0 0 0-20 20"/><path d="M32 14a20 20 0 0 1 20 20"/>`},
		{"globe", "Globe", `<circle cx="32" cy="32" r="19"/><ellipse cx="32" cy="32" rx="8" ry="19"/><path d="M13 32h38"/>`},
		{"bolt", "Bolt", `<path d="M36 10 18 36h12l-2 18 18-26H34z"/>`},
		{"cloud", "Cloud", `<path d="M22 46a10 10 0 0 1-1-20 13 13 0 0 1 25 3 8.5 8.5 0 0 1-2 17z"/>`},
		{"hexagon", "Hexagon", `<path d="M32 10 51 21v22L32 54 13 43V21z"/><circle cx="32" cy="32" r="6"/>`},
		{"cube", "Cube", `<path d="M32 10 50 20v22L32 54 14 42V20z"/><path d="m14 20 18 11 18-11M32 31v23"/>`},
		{"badge", "ID badge", `<rect x="10" y="17" width="44" height="30" rx="4"/><circle cx="24" cy="30" r="5"/><path d="M17 41a8 6 0 0 1 14 0M36 27h12M36 35h10"/>`},
		{"compass", "Compass", `<circle cx="32" cy="32" r="20"/><path d="m40 24-4 12-12 4 4-12z"/>`},
		{"star", "Star", `<path d="m32 11 6.5 14 15 1.8-11 10.2 3 15L32 44.6 18.5 52l3-15-11-10.2 15-1.8z"/>`},
	}
}

// FindIcon returns the built-in icon with the given id.
func FindIcon(id string) (Icon, bool) {
	for _, i := range Icons() {
		if i.ID == id {
			return i, true
		}
	}
	return Icon{}, false
}

func tile(accent, inner string) string {
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="%s"/><stop offset="1" stop-color="%s"/></linearGradient></defs><rect width="64" height="64" rx="14" fill="url(#g)"/>%s</svg>`,
		accent, Mix(accent, "#000000", 0.25), inner)
}

// IconSVG renders a built-in icon on a tile in the accent colour.
func IconSVG(id, accent string) (string, bool) {
	icon, ok := FindIcon(id)
	if !ok || !ValidColor(accent) {
		return "", false
	}
	ink := OnAccent(accent)
	return tile(accent, fmt.Sprintf(`<g fill="none" stroke="%s" stroke-width="4" stroke-linecap="round" stroke-linejoin="round">%s</g>`, ink, icon.Glyph)), true
}

// InitialSVG renders the product's first letter on a tile in the accent colour: the default logo and favicon.
func InitialSVG(initial, accent string) string {
	if !ValidColor(accent) {
		accent = Defaults.Accent
	}
	r := []rune(strings.ToUpper(initial))
	letter := "N"
	if len(r) > 0 && (r[0] >= 'A' && r[0] <= 'Z' || r[0] >= '0' && r[0] <= '9' || r[0] > 127) {
		letter = xmlEscape(string(r[0]))
	}
	return tile(accent, fmt.Sprintf(`<text x="32" y="45" text-anchor="middle" font-family="Inter,Arial,sans-serif" font-size="38" font-weight="800" fill="%s">%s</text>`, OnAccent(accent), letter))
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}
