package imapx

import (
	"slices"
	"strings"

	"golang.org/x/net/html"
)

// blockTags start a new line in the text rendering.
var blockTags = map[string]bool{
	"address": true, "article": true, "aside": true, "br": true, "dd": true, "div": true,
	"dl": true, "dt": true, "fieldset": true, "figcaption": true, "figure": true,
	"footer": true, "form": true, "header": true, "hr": true, "li": true, "main": true,
	"nav": true, "section": true, "tr": true,
}

// paraTags are separated from their surroundings by a blank line.
var paraTags = map[string]bool{
	"blockquote": true, "h1": true, "h2": true, "h3": true, "h4": true, "h5": true,
	"h6": true, "ol": true, "p": true, "pre": true, "table": true, "ul": true,
}

// skipTags have content that is never shown as text.
var skipTags = map[string]bool{
	"head": true, "script": true, "style": true, "title": true,
	"template": true, "iframe": true,
}

// HTMLToText renders HTML as readable plain text: markup and scripts are
// dropped, block elements become line breaks, links keep their target, and
// runs of whitespace collapse. It reads the page as a browser does, so
// missing or misplaced tags don't hide what follows them. Text hidden by
// styling is kept.
func HTMLToText(src string) string {
	// No scripts run in mail, so <noscript> content is shown.
	root, err := html.ParseWithOptions(strings.NewReader(src), html.ParseOptionEnableScripting(false))
	if err != nil {
		return bareText(src) // nested too deeply for a page
	}
	var r textRenderer
	r.node(root, false)
	return tidy(r.b.String())
}

// bareText is every piece of text in src, styles and scripts included.
func bareText(src string) string {
	z := html.NewTokenizer(strings.NewReader(src))
	var words []string
	for {
		switch z.Next() {
		case html.ErrorToken:
			return strings.Join(words, " ")
		case html.TextToken:
			words = append(words, strings.Fields(string(z.Text()))...)
		}
	}
}

type textRenderer struct{ b strings.Builder }

func (r *textRenderer) ends(suffixes ...string) bool {
	s := r.b.String()
	return s == "" || slices.ContainsFunc(suffixes, func(x string) bool { return strings.HasSuffix(s, x) })
}

func (r *textRenderer) newline() {
	if !r.ends("\n") {
		r.b.WriteByte('\n')
	}
}

func (r *textRenderer) boundary(tag string) {
	if paraTags[tag] || blockTags[tag] {
		r.newline()
	}
	if paraTags[tag] && !r.ends("\n\n") {
		r.b.WriteByte('\n')
	}
}

func (r *textRenderer) node(n *html.Node, pre bool) {
	switch n.Type {
	case html.TextNode:
		text := n.Data
		if !pre {
			if text = strings.Join(strings.Fields(text), " "); text == "" {
				return
			}
			if !r.ends("\n", " ") {
				r.b.WriteByte(' ')
			}
		}
		r.b.WriteString(text)
		return
	case html.ElementNode:
		if skipTags[n.Data] && n.Namespace == "" {
			return
		}
		switch n.Data {
		case "li":
			r.newline()
			r.b.WriteString("- ")
		case "td", "th":
			if !r.ends("\n", " ") {
				r.b.WriteByte(' ')
			}
		default:
			r.boundary(n.Data)
		}
		pre = pre || n.Data == "pre"
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		r.node(c, pre)
	}
	if n.Type != html.ElementNode {
		return
	}
	if n.Data == "a" {
		for _, a := range n.Attr {
			if link := webLink(a.Val); a.Key == "href" && link != "" {
				r.b.WriteString(" (" + link + ")")
				break
			}
		}
	}
	r.boundary(n.Data)
}

// webLink is href as a browser follows it, or "" if it isn't a web address.
func webLink(href string) string {
	href = strings.TrimSpace(strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(href))
	low := strings.ToLower(href)
	if strings.HasPrefix(low, "http:") || strings.HasPrefix(low, "https:") || strings.HasPrefix(low, "//") {
		return href
	}
	return ""
}

// tidy trims lines and limits blank lines to one.
func tidy(s string) string {
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	blank := false
	for _, l := range lines {
		l = strings.TrimRight(l, " \t")
		if strings.TrimSpace(l) == "" {
			if !blank && len(out) > 0 {
				out = append(out, "")
			}
			blank = true
			continue
		}
		blank = false
		out = append(out, strings.TrimLeft(l, " "))
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}
