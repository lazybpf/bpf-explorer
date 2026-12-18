package web

import (
	"regexp"
	"strings"
	"testing"
)

// paletteVars returns the custom properties a CSS block defines.
func paletteVars(block string) map[string]bool {
	vars := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\s*(--[a-z-]+):`).FindAllStringSubmatch(block, -1) {
		vars[m[1]] = true
	}
	return vars
}

// cssBlock returns the body of the rule that opens with selector.
func cssBlock(t *testing.T, page, selector string) string {
	t.Helper()
	start := strings.Index(page, selector+" {")
	if start < 0 {
		t.Fatalf("no %q rule in the stylesheet", selector)
	}
	end := strings.Index(page[start:], "\n  }")
	if end < 0 {
		t.Fatalf("%q rule is not closed", selector)
	}
	return page[start : start+end]
}

// TestThemeSwitch: the light theme defines every colour the dark one does, the
// theme is chosen before the stylesheet is read, and the diagrams take their
// colours from variables that exist.
func TestThemeSwitch(t *testing.T) {
	h, err := New(nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var buf strings.Builder
	data := pageData{Node: "node-a", Tab: "loaders", Mermaid: "flowchart LR\n  a --> b"}
	if err := h.pages["loader"].ExecuteTemplate(&buf, "layout", data); err != nil {
		t.Fatalf("execute: %v", err)
	}
	out := buf.String()

	// A colour missing from the light block would stay dark there: a near-black
	// ground behind dark ink, or the other way round.
	dark := paletteVars(cssBlock(t, out, ":root"))
	light := paletteVars(cssBlock(t, out, `:root[data-theme="light"]`))
	if len(dark) < 10 {
		t.Fatalf("found only %d palette variables; is the :root block still where this test looks?", len(dark))
	}
	for v := range dark {
		if v == "--font-mono" {
			continue
		}
		if !light[v] {
			t.Errorf("light theme does not set %s", v)
		}
	}

	// Set after the stylesheet, the page would be drawn dark first and then
	// flash to light on every navigation. The saved choice and the OS setting
	// are both read there.
	style := strings.Index(out, "<style>")
	for _, read := range []string{"localStorage.getItem('theme')", "matchMedia('(prefers-color-scheme: light)')"} {
		if at := strings.Index(out, read); at < 0 || at > style {
			t.Errorf("theme must be chosen before the stylesheet: %s at %d, style at %d", read, at, style)
		}
	}
	if !strings.Contains(out, `<div class="controls" id="theme" hidden>`) {
		t.Errorf("theme switch missing from the header\n%s", out)
	}

	// getPropertyValue of an undefined variable is "", which mermaid takes as
	// "use your default" - a white box in the middle of the diagram.
	for _, m := range regexp.MustCompile(`v\('(--[a-z-]+)'\)`).FindAllStringSubmatch(out, -1) {
		if !dark[m[1]] {
			t.Errorf("mermaid reads %s, which the palette does not define", m[1])
		}
	}
	if !strings.Contains(out, "addEventListener('themechange'") {
		t.Errorf("diagrams must redraw when the theme changes\n%s", out)
	}
}
