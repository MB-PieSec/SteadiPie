"""Small Markdown-to-HTML renderer for the static docs pages.

Supports the Markdown subset used by the repository docs (headings, fenced
code, tables, lists, blockquotes/alerts, links, images, emphasis, autolinks,
GitHub-style heading ids) plus a small allowlist sanitizer for README raw HTML.
No third-party dependencies.
"""
import html
import re

ENTITY_RE = re.compile(r"&(?:#\d+|#x[0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]+);")
AUTOLINK_RE = re.compile(r"<((?:https?://|mailto:)[^<>\s]+)>")
EMAIL_RE = re.compile(r"<([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})>")
FENCE_RE = re.compile(r"^ {0,3}```\s*([A-Za-z0-9_+-]*)\s*$")
HEADING_RE = re.compile(r"^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
HR_RE = re.compile(r"^ {0,3}(?:(?:\*\s*){3,}|(?:-\s*){3,}|(?:_\s*){3,})$")
QUOTE_RE = re.compile(r"^ {0,3}> ?(.*)$")
LIST_RE = re.compile(r"^( *)([-*+]|\d+[.)])( +)(.*)$")
TABLE_SEP_RE = re.compile(r"^:?-{3,}:?$")
HTML_BLOCK_START = re.compile(
    r"^ {0,3}</?(?:div|p|img|table|details|figure|blockquote|pre|ul|ol|hr|br)(?:\s|/?>)",
    re.I,
)
ATTR_RE = re.compile(
    r'([A-Za-z_:][-A-Za-z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'=<>`]+)))?'
)
ALLOWED_HTML = {
    "div", "p", "a", "img", "strong", "em", "sub", "sup", "br", "code",
    "kbd", "details", "summary", "table", "thead", "tbody", "tr", "td", "th",
}
ALLOWED_ATTRS = {
    "a": {"href", "title"},
    "img": {"src", "alt", "title", "width", "height"},
    "p": {"align"},
    "div": {"align"},
    "td": {"align"},
    "th": {"align"},
}
ALERT_LABELS = {
    "NOTE": ("Note", "note"),
    "TIP": ("Tip", "tip"),
    "IMPORTANT": ("Important", "important"),
    "WARNING": ("Warning", "warning"),
    "CAUTION": ("Caution", "warning"),
}
SCHEMES = ("http://", "https://", "mailto:")


def escape_text(text):
    """Escape text but preserve existing HTML entities."""
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(
        r"&(?!#\d+;|#x[0-9A-Fa-f]+;|[A-Za-z][A-Za-z0-9]+;)", "&amp;", text
    )


def escape_attr(text):
    return html.escape(text, quote=True)


def decode_entities(text):
    """Decode only complete entity references; bare & in URLs must survive."""
    return ENTITY_RE.sub(lambda m: html.unescape(m.group(0)), text)


def slugify(text):
    text = text.strip().lower()
    text = re.sub(r"[^\w\s-]", "", text)
    text = re.sub(r"\s+", "-", text).strip("-")
    return text or "section"


def safe_url(url):
    cleaned = re.sub(r"[\x00-\x20\x7f]+", "", url or "")
    if not cleaned:
        return False
    lower = cleaned.lower()
    scheme = re.match(r"^[a-z][a-z0-9+.-]*:", lower)
    if scheme and not lower.startswith(("http://", "https://", "mailto:")):
        return False
    return not lower.startswith("//")


class MarkdownRenderer:
    """Render one Markdown document. `resolve(target, is_image)` rewrites URLs."""

    def __init__(self, resolve):
        self.resolve = resolve
        self.headings = []
        self._slugs = {}

    def render(self, text):
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        body = self._blocks(text.split("\n"))
        return body, self.headings

    def _unique_slug(self, text):
        base = slugify(text)
        count = self._slugs.get(base, 0)
        self._slugs[base] = count + 1
        return base if count == 0 else f"{base}-{count}"

    def _blocks(self, lines):
        out = []
        i = 0
        while i < len(lines):
            line = lines[i]
            if not line.strip():
                i += 1
                continue

            m = FENCE_RE.match(line)
            if m:
                lang = m.group(1)
                i += 1
                code = []
                while i < len(lines) and not re.match(r"^ {0,3}```\s*$", lines[i]):
                    code.append(lines[i])
                    i += 1
                if i < len(lines):
                    i += 1
                attrs = f' data-lang="{escape_attr(lang)}"' if lang else ""
                out.append(
                    f"<pre class=\"code-block\"{attrs}><code>"
                    + html.escape("\n".join(code), quote=False)
                    + "</code></pre>"
                )
                continue

            m = HEADING_RE.match(line)
            if m:
                level = len(m.group(1))
                raw = m.group(2).strip()
                title = self._inline(raw)
                plain = html.unescape(re.sub(r"<[^>]+>", "", title))
                slug = self._unique_slug(plain)
                self.headings.append((level, plain, slug))
                out.append(f'<h{level} id="{escape_attr(slug)}">{title}</h{level}>')
                i += 1
                continue

            if HR_RE.match(line):
                out.append("<hr>")
                i += 1
                continue

            if QUOTE_RE.match(line):
                quoted = []
                while i < len(lines):
                    qm = QUOTE_RE.match(lines[i])
                    if not qm:
                        break
                    quoted.append(qm.group(1))
                    i += 1
                alert = None
                if quoted and (am := re.fullmatch(r"\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]", quoted[0].strip())):
                    alert = am.group(1)
                    quoted = quoted[1:]
                inner = self._blocks(quoted)
                if alert:
                    label, kind = ALERT_LABELS[alert]
                    out.append(
                        f'<div class="callout callout-{kind}" role="note">'
                        f'<p class="callout-title">{label}</p>{inner}</div>'
                    )
                else:
                    out.append(f"<blockquote>{inner}</blockquote>")
                continue

            if HTML_BLOCK_START.match(line):
                block = []
                while i < len(lines) and lines[i].strip():
                    block.append(lines[i])
                    i += 1
                cleaned = self._raw_html("\n".join(block))
                if cleaned.strip():
                    out.append(cleaned)
                continue

            if self._is_table(lines, i):
                out.append(self._table(lines, i))
                # _table updates lines in place via consumed rows indicator
                i = self._table_end
                continue

            if LIST_RE.match(line):
                html_list, i = self._list(lines, i)
                out.append(html_list)
                continue

            para = []
            while i < len(lines) and lines[i].strip():
                if para and self._starts_block(lines, i):
                    break
                para.append(lines[i].strip() if not lines[i].startswith("  ") else lines[i].lstrip())
                i += 1
            out.append(f"<p>{self._inline(' '.join(para))}</p>")
        return "\n".join(out)

    def _starts_block(self, lines, i):
        line = lines[i]
        return bool(
            FENCE_RE.match(line)
            or HEADING_RE.match(line)
            or HR_RE.match(line)
            or QUOTE_RE.match(line)
            or HTML_BLOCK_START.match(line)
            or self._is_table(lines, i)
            or LIST_RE.match(line)
        )

    @staticmethod
    def _is_table(lines, i):
        if i + 1 >= len(lines) or "|" not in lines[i] or "-" not in lines[i + 1]:
            return False
        sep = split_table_row(lines[i + 1])
        return bool(sep) and all(TABLE_SEP_RE.match(cell.strip()) for cell in sep)

    def _table(self, lines, i):
        header = split_table_row(lines[i])
        i += 2
        rows = []
        while i < len(lines) and lines[i].strip() and "|" in lines[i]:
            rows.append(split_table_row(lines[i]))
            i += 1
        width = len(header)
        head_cells = "".join(f"<th>{self._inline(c)}</th>" for c in header)
        body_html = []
        for row in rows:
            row = (row + [""] * width)[:width]
            cells = "".join(f"<td>{self._inline(c)}</td>" for c in row)
            body_html.append(f"<tr>{cells}</tr>")
        table = (
            '<div class="table-wrap"><table><thead><tr>'
            + head_cells
            + "</tr></thead><tbody>"
            + "".join(body_html)
            + "</tbody></table></div>"
        )
        self._table_end = i
        return table

    def _list(self, lines, i):
        first = LIST_RE.match(lines[i])
        base_indent = len(first.group(1))
        ordered = first.group(2)[0].isdigit()
        start = int(re.match(r"\d+", first.group(2)).group(0)) if ordered else 1
        items = []
        while i < len(lines):
            if not lines[i].strip():
                j = i + 1
                while j < len(lines) and not lines[j].strip():
                    j += 1
                nm = LIST_RE.match(lines[j]) if j < len(lines) else None
                if nm and len(nm.group(1)) == base_indent and (
                    nm.group(2)[0].isdigit()
                ) == ordered:
                    i = j
                    continue
                break
            m = LIST_RE.match(lines[i])
            if not m or len(m.group(1)) != base_indent:
                break
            marker = m.group(2)
            if marker[0].isdigit() != ordered:
                break
            indent = len(m.group(1))
            content_indent = indent + len(marker) + len(m.group(3))
            item = [m.group(4)]
            i += 1
            while i < len(lines):
                line = lines[i]
                if not line.strip():
                    j = i + 1
                    while j < len(lines) and not lines[j].strip():
                        j += 1
                    if j >= len(lines):
                        i = j
                        break
                    nxt = lines[j]
                    nindent = len(nxt) - len(nxt.lstrip(" "))
                    nm = LIST_RE.match(nxt)
                    if nindent > indent:
                        item.append("")
                        i += 1
                        continue
                    if nm and len(nm.group(1)) == indent and (
                        nm.group(2)[0].isdigit()
                    ) == ordered:
                        i = j
                        break
                    break
                indent_here = len(line) - len(line.lstrip(" "))
                lm = LIST_RE.match(line)
                if indent_here > indent:
                    cut = min(indent_here, content_indent)
                    item.append(line[cut:])
                    i += 1
                    continue
                if lm and len(lm.group(1)) == indent:
                    break
                if item and item[-1].strip():
                    item.append(line.lstrip())
                    i += 1
                    continue
                break
            items.append("".join(f"<li>{self._blocks(item)}</li>"))
        tag = "ol" if ordered else "ul"
        start_attr = f' start="{start}"' if ordered and start != 1 else ""
        return f"<{tag}{start_attr}>{''.join(items)}</{tag}>", i

    def _inline(self, text):
        out = []
        i = 0
        n = len(text)
        while i < n:
            ch = text[i]
            if ch == "`":
                j = text.find("`", i + 1)
                if j != -1:
                    code = text[i + 1:j].replace("\n", " ")
                    out.append("<code>" + html.escape(code, quote=False) + "</code>")
                    i = j + 1
                    continue
            if ch == "!" and i + 1 < n and text[i + 1] == "[":
                parsed = self._link_at(text, i + 1)
                if parsed:
                    label, dest, title, end = parsed
                    resolved = self.resolve(dest, True)
                    if resolved and safe_url(resolved):
                        alt = escape_attr(re.sub(r"[`*_\[\]]", "", label))
                        title_attr = f' title="{escape_attr(title)}"' if title else ""
                        out.append(
                            f'<img src="{escape_attr(resolved)}" alt="{alt}"'
                            f' loading="lazy"{title_attr}>'
                        )
                    i = end
                    continue
            if ch == "[":
                parsed = self._link_at(text, i)
                if parsed:
                    label, dest, title, end = parsed
                    resolved = self.resolve(dest, False)
                    inner = self._inline(label)
                    if resolved and safe_url(resolved):
                        title_attr = f' title="{escape_attr(title)}"' if title else ""
                        out.append(f'<a href="{escape_attr(resolved)}"{title_attr}>{inner}</a>')
                    else:
                        out.append(inner)
                    i = end
                    continue
            if ch == "<":
                m = AUTOLINK_RE.match(text, i)
                if m:
                    url = m.group(1)
                    out.append(f'<a href="{escape_attr(url)}">{escape_text(url)}</a>')
                    i = m.end()
                    continue
                m = EMAIL_RE.match(text, i)
                if m:
                    addr = m.group(1)
                    out.append(
                        f'<a href="mailto:{escape_attr(addr)}">{escape_text(addr)}</a>'
                    )
                    i = m.end()
                    continue
                out.append("&lt;")
                i += 1
                continue
            if ch == "&":
                m = ENTITY_RE.match(text, i)
                if m:
                    out.append(m.group(0))
                    i = m.end()
                else:
                    out.append("&amp;")
                    i += 1
                continue
            if ch == "\\" and i + 1 < n and text[i + 1] in r"\`*_{}[]()#+-.!|>":
                out.append(escape_text(text[i + 1]))
                i += 2
                continue
            if ch in "*_":
                parsed = self._emphasis(text, i)
                if parsed:
                    tag, inner, end = parsed
                    out.append(f"<{tag}>{self._inline(inner)}</{tag}>")
                    i = end
                    continue
            if ch == "<":
                out.append("&lt;")
            elif ch == ">":
                out.append("&gt;")
            else:
                out.append(ch)
            i += 1
        return "".join(out)

    @staticmethod
    def _emphasis(text, i):
        ch = text[i]
        n = len(text)
        double = i + 1 < n and text[i + 1] == ch
        if ch == "_":
            before = text[i - 1] if i > 0 else " "
            if before.isalnum():
                return None
        if double:
            j = text.find(ch * 2, i + 2)
            if j == -1 or j == i + 2 or text[i + 2].isspace() or text[j - 1].isspace():
                return None
            if ch == "_" and j + 2 < n and text[j + 2].isalnum():
                return None
            return "strong", text[i + 2:j], j + 2
        j = text.find(ch, i + 1)
        if j == -1 or j == i + 1 or text[i + 1].isspace() or text[j - 1].isspace():
            return None
        if ch == "_" and j + 1 < n and text[j + 1].isalnum():
            return None
        return "em", text[i + 1:j], j + 1

    @staticmethod
    def _link_at(text, start):
        depth = 1
        j = start + 1
        n = len(text)
        while j < n:
            if text[j] == "\\":
                j += 2
                continue
            if text[j] == "`":
                k = text.find("`", j + 1)
                if k != -1:
                    j = k + 1
                    continue
            if text[j] == "[":
                depth += 1
            elif text[j] == "]":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if j >= n or j + 1 >= n or text[j + 1] != "(":
            return None
        k = j + 2
        pdepth = 1
        while k < n:
            if text[k] == "\\":
                k += 2
                continue
            if text[k] == "(":
                pdepth += 1
            elif text[k] == ")":
                pdepth -= 1
                if pdepth == 0:
                    break
            k += 1
        if k >= n:
            return None
        label = text[start + 1:j]
        inside = text[j + 2:k].strip()
        if not inside:
            return None
        title = ""
        if inside.startswith("<") and ">" in inside:
            dest, rest = inside[1:].split(">", 1)
            rest = rest.strip()
            if rest:
                title = rest.strip("\"'")
        else:
            parts = inside.split(None, 1)
            dest = parts[0]
            if len(parts) == 2:
                title = parts[1].strip().strip("\"'()")
        dest = decode_entities(re.sub(r"\\([\\()])", r"\1", dest))
        return label, dest, title, k + 1

    def _raw_html(self, block):
        block = re.sub(r"<!--.*?-->", "", block, flags=re.S)
        block = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", "", block, flags=re.I | re.S)
        # Drop remote images entirely; docs must stay self-contained.
        block = re.sub(
            r'<img\b[^>]*\bsrc\s*=\s*["\'](?:https?:)?//[^"\']*["\'][^>]*>',
            "",
            block,
            flags=re.I,
        )
        out = []
        pos = 0
        for match in re.finditer(r"<(/?)([A-Za-z][A-Za-z0-9]*)([^<>]*)>", block, re.S):
            out.append(escape_text(block[pos:match.start()]))
            pos = match.end()
            closing, tag, attrs = match.group(1), match.group(2).lower(), match.group(3)
            if tag not in ALLOWED_HTML:
                continue
            if closing:
                out.append(f"</{tag}>")
                continue
            cleaned = []
            allowed = ALLOWED_ATTRS.get(tag, set())
            for am in ATTR_RE.finditer(attrs):
                name = am.group(1).lower()
                value = next((v for v in am.groups()[1:] if v is not None), "")
                if name not in allowed or name.startswith("on"):
                    continue
                value = decode_entities(value).strip()
                if name == "href":
                    new = self.resolve(value, False)
                    if not new or not safe_url(new):
                        continue
                    value = new
                elif name == "src":
                    new = self.resolve(value, True)
                    if not new or not safe_url(new):
                        continue
                    value = new
                cleaned.append(f' {name}="{escape_attr(value)}"')
            suffix = " /" if attrs.rstrip().endswith("/") and tag in ("img", "br") else ""
            out.append(f"<{tag}{''.join(cleaned)}{suffix}>")
        out.append(escape_text(block[pos:]))
        result = "".join(out)
        result = re.sub(r"<a\b[^>]*>\s*</a>", "", result)
        return re.sub(r"<p\b[^>]*>\s*</p>", "", result)


def split_table_row(line):
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|") and not s.endswith("\\|"):
        s = s[:-1]
    cells = []
    buf = []
    i = 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s) and s[i + 1] == "|":
            buf.append("|")
            i += 2
            continue
        if s[i] == "|":
            cells.append("".join(buf).strip())
            buf = []
        else:
            buf.append(s[i])
        i += 1
    cells.append("".join(buf).strip())
    return cells
