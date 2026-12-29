package reports

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strings"
)

// pdfWriter is a minimal PDF generator: pages of wrapped Helvetica text,
// headings, colored severity tags and simple tables. No external fonts
// needed (Type1 base-14), so reports render in any PDF viewer.
type pdfWriter struct {
	pages   []string // each page's content stream
	cur     strings.Builder
	y       float64
	pageNum int
	width   float64
	height  float64
	margin  float64
	lineH   float64
}

func newPDF() *pdfWriter {
	w := &pdfWriter{width: 595.28, height: 841.89, margin: 56, lineH: 16, y: 841.89 - 56}
	w.newPage()
	return w
}

func (w *pdfWriter) newPage() {
	if w.pageNum > 0 {
		w.pages = append(w.pages, w.cur.String())
	}
	w.pageNum++
	w.cur.Reset()
	w.y = w.height - w.margin
}

func (w *pdfWriter) ensure(h float64) {
	if w.y-h < w.margin {
		w.newPage()
	}
}

// text draws one line of text at the current position.
func (w *pdfWriter) text(s string, size float64, gray float64, bold bool) {
	w.ensure(w.lineH)
	font := "/F1"
	if bold {
		font = "/F2"
	}
	grayStr := fmt.Sprintf("%.3f", gray)
	w.cur.WriteString(fmt.Sprintf("BT %s %.1f Tf %s g 1 0 0 1 %.2f %.2f Tm (%s) Tj ET\n", font, size, grayStr, w.margin, w.y, pdfEscape(s)))
	w.y -= w.lineH
}

func (w *pdfWriter) gap(h float64) { w.y -= h }

// heading draws a section heading with a rule.
func (w *pdfWriter) heading(s string) {
	w.gap(6)
	w.ensure(36)
	w.text(s, 14, 0.1, true)
	w.cur.WriteString(fmt.Sprintf("%.3f G 0.8 w %.2f %.2f m %.2f %.2f l S\n", 0.85, w.margin, w.y+4, w.width-w.margin, w.y+4))
	w.gap(2)
}

// wrapText writes wrapped paragraphs.
func (w *pdfWriter) para(s string, size float64, gray float64) {
	for _, line := range wrapPDF(s, size, w.width-2*w.margin) {
		w.text(line, size, gray, false)
	}
	w.gap(4)
}

// bullet writes a bulleted line (wrapped).
func (w *pdfWriter) bullet(s string) {
	for i, line := range wrapPDF(s, 10, w.width-2*w.margin-12) {
		if i == 0 {
			w.text("• "+line, 10, 0.25, false)
		} else {
			w.text("  "+line, 10, 0.25, false)
		}
	}
}

// tag writes a colored label chip.
func (w *pdfWriter) tag(label string, rgb [3]float64) {
	w.ensure(w.lineH)
	w.cur.WriteString(fmt.Sprintf("q %.2f %.2f %.2f rg %.2f %.2f %.2f %.2f re f Q\n", rgb[0], rgb[1], rgb[2], float64(w.margin), w.y-3, float64(len(label))*5.4+12, 14.0))
	w.cur.WriteString(fmt.Sprintf("BT /F1 8 Tf 1 1 1 rg 1 0 0 1 %.2f %.2f Tm (%s) Tj ET\n", w.margin+6, w.y, pdfEscape(strings.ToUpper(label))))
	w.y -= w.lineH
}

// tableHeader draws a table header row.
func (w *pdfWriter) tableRow(cols []string, widths []float64, bold bool) {
	w.ensure(w.lineH)
	x := w.margin
	for i, c := range cols {
		font := "/F1"
		if bold {
			font = "/F2"
		}
		w.cur.WriteString(fmt.Sprintf("BT %s 8.5 Tf 0.35 g 1 0 0 1 %.2f %.2f Tm (%s) Tj ET\n", font, x, w.y, pdfEscape(truncate(c, int(widths[i]/4.6)))))
		x += widths[i]
	}
	w.y -= w.lineH
	w.cur.WriteString(fmt.Sprintf("0.85 G 0.5 w %.2f %.2f m %.2f %.2f l S\n", w.margin, w.y+4, w.width-w.margin, w.y+4))
}

func truncate(s string, n int) string {
	if n > 0 && len(s) > n {
		return s[:n-1] + "…"
	}
	return s
}

// PDF renders the report as a PDF file.
func (d *Data) PDF() []byte {
	w := newPDF()

	// Title block
	w.text("API Fortress — Security Assessment Report", 20, 0.1, true)
	w.para(fmt.Sprintf("Project: %s   ·   Environment: %s", d.Project.Name, d.Project.Environment), 11, 0.3)
	w.para(fmt.Sprintf("Generated: %s UTC   ·   Assessment: #%d (%s mode, %s)", d.GeneratedAt.Format("2006-01-02 15:04"), d.Assessment.ID, d.Assessment.Mode, d.Assessment.Status), 10, 0.45)
	w.gap(4)

	// Summary numbers
	w.heading("Summary")
	w.tableRow([]string{"Endpoints assessed", "Requests sent", "Findings", "Critical", "High"}, []float64{110, 90, 80, 70, 70}, true)
	w.tableRow([]string{
		fmt.Sprint(d.Assessment.Targets), fmt.Sprint(d.Assessment.Requests), fmt.Sprint(len(d.Findings)),
		fmt.Sprint(d.SeverityCount["critical"]), fmt.Sprint(d.SeverityCount["high"]),
	}, []float64{110, 90, 80, 70, 70}, false)
	w.gap(6)

	// Scope
	w.heading("Target Scope")
	if len(d.Targets) == 0 {
		w.bullet("No authorized targets configured")
	}
	for _, t := range d.Targets {
		w.bullet(t)
	}
	w.bullet("Requests to hosts outside this list are blocked before leaving this machine.")
	w.gap(6)

	// Methodology
	w.heading("Methodology")
	for _, m := range d.Methodology {
		w.bullet(m)
	}
	w.gap(6)

	// Findings
	w.heading(fmt.Sprintf("Findings (%d)", len(d.Findings)))
	if len(d.Findings) == 0 {
		w.para("No findings were recorded in this assessment. This does not guarantee the absence of vulnerabilities.", 10, 0.35)
	}
	for _, f := range d.Findings {
		w.ensure(70)
		w.tag(string(f.Severity), severityRGB(string(f.Severity)))
		w.text(fmt.Sprintf("#%d  %s", f.ID, f.Title), 11, 0.1, true)
		w.para(f.CheckID+" · "+f.Category+" · "+f.EndpointLabel+" · "+f.CreatedAt.Format("2006-01-02 15:04 UTC"), 8.5, 0.45)
		w.para("Evidence: "+f.Evidence, 9, 0.25)
		w.para("Explanation: "+f.Explanation, 9, 0.25)
		w.para("Reproduction: "+f.Reproduction, 9, 0.25)
		w.para("Remediation: "+f.Remediation, 9, 0.25)
		w.gap(6)
	}

	// Endpoints table
	w.heading("Tested Endpoints")
	w.tableRow([]string{"Method", "Path", "Host", "Auth", "Status", "Risk"}, []float64{48, 150, 110, 55, 50, 40}, true)
	for _, e := range d.Endpoints {
		w.tableRow([]string{e.Method, e.Path, e.Host, string(e.AuthType), e.Status, fmt.Sprint(e.RiskScore)}, []float64{48, 150, 110, 55, 50, 40}, false)
	}
	w.gap(6)

	// Limitations
	w.heading("Limitations")
	for _, l := range d.Limitations {
		w.bullet(l)
	}
	w.gap(10)
	w.para("Generated locally by API Fortress. All analysis was performed on this machine; no data was uploaded. This report is not an OWASP certification and not a guarantee of security.", 8.5, 0.45)

	w.pages = append(w.pages, w.cur.String())
	return w.assemble(w.pages)
}

func severityRGB(sev string) [3]float64 {
	switch sev {
	case "critical":
		return [3]float64{0.94, 0.2, 0.33}
	case "high":
		return [3]float64{0.95, 0.55, 0.16}
	case "medium":
		return [3]float64{0.87, 0.75, 0.08}
	case "low":
		return [3]float64{0.35, 0.68, 0.42}
	default:
		return [3]float64{0.45, 0.52, 0.68}
	}
}

// assemble builds the real PDF with correct object numbering.
func (w *pdfWriter) assemble(pages []string) []byte {
	var buf bytes.Buffer
	offsets := map[int]int{}

	appendObj := func(num int, body string) {
		offsets[num] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", num, body)
	}

	buf.WriteString("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")

	appendObj(1, "<< /Type /Catalog /Pages 2 0 R >>")

	// Pages object placeholder (filled after we know page ids: 4..N)
	kids := make([]string, len(pages))
	objID := 4
	for i := range pages {
		kids[i] = fmt.Sprintf("%d 0 R", objID)
		objID++
	}
	appendObj(2, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(pages)))
	appendObj(3, "<< /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >> /F2 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >> >>")

	contentIDs := make([]int, len(pages))
	objID = 4 + len(pages) + len(pages) // page objs then content objs? simpler: interleave
	// Simpler layout: for each page i: object (4+2i) = page dict, object (5+2i) = content stream
	// We already assigned kids 4..4+n-1 for page dicts. Content streams follow.
	nextFree := 4 + len(pages)
	for i, content := range pages {
		pageID := 4 + i
		contentID := nextFree + i
		contentIDs[i] = contentID
		comp := zlibCompress(content)
		// page dict
		_ = comp
		appendObj(pageID, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << /F1 3 0 R /F2 3 0 R >> >> /Contents %d 0 R >>", w.width, w.height, contentID))
		// content stream
		offsets[contentID] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n", contentID, len(comp))
		buf.Write(comp)
		buf.WriteString("\nendstream\nendobj\n")
	}

	// xref
	xrefStart := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n", nextFree+len(pages))
	buf.WriteString("0000000000 65535 f \n")
	for id := 1; id < nextFree+len(pages); id++ {
		if off, ok := offsets[id]; ok {
			fmt.Fprintf(&buf, "%010d 00000 n \n", off)
		} else {
			buf.WriteString("0000000000 65535 f \n")
		}
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", nextFree+len(pages), xrefStart)
	return buf.Bytes()
}

func zlibCompress(s string) []byte {
	var out bytes.Buffer
	zw := zlib.NewWriter(&out)
	zw.Write([]byte(s))
	zw.Close()
	return out.Bytes()
}

// cp1252Extra maps the Unicode punctuation that WinAnsiEncoding (Windows-1252)
// places in 0x80-0x9F to its single-byte code.
var cp1252Extra = map[rune]byte{
	0x20AC: 0x80, 0x201A: 0x82, 0x0192: 0x83, 0x201E: 0x84, 0x2026: 0x85, 0x2020: 0x86, 0x2021: 0x87,
	0x02C6: 0x88, 0x2030: 0x89, 0x0160: 0x8A, 0x2039: 0x8B, 0x0152: 0x8C, 0x017D: 0x8E,
	0x2018: 0x91, 0x2019: 0x92, 0x201C: 0x93, 0x201D: 0x94, 0x2022: 0x95, 0x2013: 0x96, 0x2014: 0x97,
	0x02DC: 0x98, 0x2122: 0x99, 0x0161: 0x9A, 0x203A: 0x9B, 0x0153: 0x9C, 0x017E: 0x9E, 0x0178: 0x9F,
}

// pdfEscape escapes a string for use inside PDF text operators. The page fonts
// use WinAnsiEncoding, so every rune is emitted as ONE Windows-1252 byte
// (v1.0 wrote UTF-8 multi-byte sequences, which rendered "·" as two glyphs).
// Runes WinAnsi cannot represent become '?'.
func pdfEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '(' || r == ')' || r == '\\':
			b.WriteByte('\\')
			b.WriteByte(byte(r))
		case r == '\t' || r == '\n' || r == '\r':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7F:
			// other control characters are dropped
		case r < 0x80, r >= 0xA0 && r <= 0xFF:
			b.WriteByte(byte(r))
		default:
			if c, ok := cp1252Extra[r]; ok {
				b.WriteByte(c)
			} else {
				b.WriteByte('?')
			}
		}
	}
	return b.String()
}

// wrapPDF wraps text to a pixel width using a Helvetica width table
// approximation (average 0.5*size per char, conservative).
func wrapPDF(s string, size float64, maxWidth float64) []string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	charW := size * 0.5
	maxChars := int(maxWidth / charW)
	if maxChars < 10 {
		maxChars = 10
	}
	var lines []string
	cur := ""
	for _, word := range words {
		if len(cur)+len(word)+1 > maxChars {
			if cur != "" {
				lines = append(lines, cur)
			}
			// hard-split very long words
			for len(word) > maxChars {
				lines = append(lines, word[:maxChars])
				word = word[maxChars:]
			}
			cur = word
		} else {
			if cur == "" {
				cur = word
			} else {
				cur += " " + word
			}
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}
