package httpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// browserPath finds a headless-capable browser, or skips the test: these checks run the real ui.js and app.css.
func browserPath(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"chromium-browser", "chromium", "google-chrome", "google-chrome-stable"} {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	t.Skip("no Chromium or Chrome installed")
	return ""
}

// runPage opens a page that loads the application's own stylesheet and script, lets its inline test code run, and
// returns the JSON that code left in <pre id="out">.
func runPage(t *testing.T, body, script string) map[string]any {
	t.Helper()
	browser := browserPath(t)
	dir := t.TempDir()
	for _, name := range []string{"app.css", "ui.js"} {
		data, err := os.ReadFile(filepath.Join("static", name))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	page := `<!doctype html><html><head><meta charset="utf-8"><link rel="stylesheet" href="app.css"><script src="ui.js" defer></script></head><body>` +
		body + `<pre id="out"></pre><script>window.addEventListener('load',function(){setTimeout(function(){var out={};` + script + `
document.getElementById('out').textContent=JSON.stringify(out);},300);});</script></body></html>`
	file := filepath.Join(dir, "page.html")
	if err := os.WriteFile(file, []byte(page), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, browser, "--headless=new", "--no-sandbox", "--disable-gpu", "--virtual-time-budget=4000",
		"--user-data-dir="+filepath.Join(dir, "profile"), "--allow-file-access-from-files", "--dump-dom", "file://"+file).Output()
	if err != nil {
		t.Skipf("the browser could not run here: %v", err)
	}
	match := regexp.MustCompile(`<pre id="out">([^<]*)</pre>`).FindSubmatch(output)
	if match == nil {
		t.Fatalf("the test page left no result:\n%.500s", output)
	}
	var result map[string]any
	if err = json.Unmarshal([]byte(html.UnescapeString(string(match[1]))), &result); err != nil {
		t.Fatalf("result %q: %v", match[1], err)
	}
	return result
}

func wideTable(id string, columns, rows int, tbodyAttrs string) string {
	var head, row strings.Builder
	for i := 0; i < columns; i++ {
		fmt.Fprintf(&head, "<th>Column %d</th>", i)
		fmt.Fprintf(&row, "<td><code>value-%d-averyveryverylongunbreakablevalue</code></td>", i)
	}
	var body strings.Builder
	for i := 0; i < rows; i++ {
		body.WriteString("<tr>" + row.String() + "</tr>")
	}
	return fmt.Sprintf(`<section class="panel"><table id="%s"><thead><tr>%s</tr></thead><tbody %s>%s</tbody></table></section>`, id, head.String(), tbodyAttrs, body.String())
}

// A table that is wider than the page scrolls sideways, and its columns can be resized with the mouse and the
// keyboard, remembered, and reset.
func TestTablesScrollSidewaysAndColumnsResize(t *testing.T) {
	body := `<div class="shell"><main class="content" style="width:900px">` + wideTable("wide", 12, 2, "") +
		`<section class="panel"><table class="endpoints"><tbody><tr><th>Key</th><td>value</td></tr></tbody></table></section></main></div>`
	result := runPage(t, body, `
var wrap=document.querySelector('#wide').closest('.table-scroll');
out.wrapped=!!wrap; out.scrolls=wrap.scrollWidth>wrap.clientWidth;
out.panelClips=wrap.parentElement.scrollWidth<=wrap.parentElement.clientWidth+1;
out.handles=document.querySelectorAll('#wide .col-resizer').length;
out.keyValueTableUntouched=!document.querySelector('table.endpoints').closest('.table-scroll');
var th=document.querySelectorAll('#wide thead th')[1], handle=th.querySelector('.col-resizer');
function fire(type,x){handle.dispatchEvent(new PointerEvent(type,{bubbles:true,clientX:x,pointerId:1}));}
var before=th.getBoundingClientRect().width; fire('pointerdown',100); fire('pointermove',180); fire('pointerup',180);
out.grew=Math.round(th.getBoundingClientRect().width-before);
fire('pointerdown',300); fire('pointermove',-500); fire('pointerup',-500);
out.minimumHolds=Math.round(th.getBoundingClientRect().width)>=48;
var key='colw:'+location.pathname+':wide'; out.remembered=!!localStorage.getItem(key);
handle.dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowRight',bubbles:true}));
out.keyboardGrows=Math.round(th.getBoundingClientRect().width)>48;
handle.dispatchEvent(new MouseEvent('dblclick',{bubbles:true}));
out.reset=document.querySelector('#wide').style.tableLayout===''&&!localStorage.getItem(key);`)
	for name, want := range map[string]any{"wrapped": true, "scrolls": true, "panelClips": true, "handles": float64(12), "keyValueTableUntouched": true, "grew": float64(80), "minimumHolds": true, "remembered": true, "keyboardGrows": true, "reset": true} {
		if result[name] != want {
			t.Errorf("%s = %v, want %v (all: %v)", name, result[name], want, result)
		}
	}
}

// The wrapper must not break the page controls that the table's pagination adds after the table.
func TestPaginationSurvivesTheScrollWrapper(t *testing.T) {
	body := `<div class="shell"><main class="content">` + wideTable("paged", 4, 12, `data-paginate data-page-size="5"`) + `</main></div>`
	result := runPage(t, body, `
var wrap=document.querySelector('#paged').closest('.table-scroll');
out.controlsOutside=!!wrap.nextElementSibling&&wrap.nextElementSibling.classList.contains('pagination');
out.info=wrap.nextElementSibling.querySelector('.page-info').textContent;
wrap.nextElementSibling.querySelectorAll('button')[1].click();
out.controls=document.querySelectorAll('.pagination').length;
out.infoAfter=document.querySelector('.pagination .page-info').textContent;`)
	if result["controlsOutside"] != true || result["controls"] != float64(1) || !strings.Contains(fmt.Sprint(result["infoAfter"]), "page 2 / 3") {
		t.Errorf("pagination: %v", result)
	}
}
