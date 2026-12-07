import re, sys
src = open(sys.argv[1]).read()
start = src.index('return `<!DOCTYPE html>') + len('return `')
# find matching end: the template ends with "</html>`;"
end = src.index('</html>`;') + len('</html>')
tpl = src[start:end]

out = []
def lit(s):
    if s:
        out.append(f"\tout.push_str({rust_str(s)});")
def rust_str(s):
    return 'r##"' + s + '"##'

def parse(t, i=0, stop_backtick=False):
    """Emit code for template t from i; returns index after closing backtick if stop_backtick."""
    buf = ''
    while i < len(t):
        if stop_backtick and t[i] == '`':
            lit(buf); return i + 1
        if t.startswith('${', i):
            lit(buf); buf = ''
            j = i + 2; depth = 1; k = j
            # find matching } accounting for nested template literals/braces
            in_bt = 0
            while k < len(t):
                c = t[k]
                if c == '`': in_bt ^= 1
                elif not in_bt and c == '{': depth += 1
                elif not in_bt and c == '}':
                    depth -= 1
                    if depth == 0: break
                elif in_bt and t.startswith('${', k):
                    # skip nested interpolation inside backtick
                    d2 = 1; k += 2
                    while d2:
                        if t[k] == '{': d2 += 1
                        elif t[k] == '}': d2 -= 1
                        k += 1
                    continue
                k += 1
            expr = t[j:k].strip()
            emit_expr(expr)
            i = k + 1
            continue
        buf += t[i]; i += 1
    lit(buf)
    return i

simple = re.compile(r'^custom\?\.(\w+)\?\.(\w+) \|\| "([^"]*)"$')
def emit_expr(e):
    m = simple.match(e)
    if m:
        out.append(f'\tout.push_str(pick(custom, "{m.group(1)}", "{m.group(2)}", r#"{m.group(3)}"#));'); return
    m = re.match(r'^custom\?\.(\w+)\s*\?\s*""\s*:\s*`([\s\S]*)`$', e)
    if m:
        out.append(f'\tif !flag(custom, "{m.group(1)}") {{')
        parse(m.group(2))
        out.append('\t}'); return
    if e.startswith('custom?.disableTitleBorder'):
        out.append('\tout.push_str(if flag(custom, "disableTitleBorder") { "transparent" } else { pick(custom, "colors", "titleBorder", "var(--destructive)") });'); return
    if e == 'sanitize(code)':
        out.append('\tout.push_str(&sanitize(code));'); return
    if e == 'encodeURIComponent(code)':
        out.append('\tout.push_str(&encode_uri_component(code));'); return
    if e.startswith('encodeURIComponent(`What does the error code'):
        out.append('\tout.push_str(&encode_uri_component(&format!("What does the error code {code} mean?")));'); return
    if e.startswith('!description'):
        out.append('\tmatch description {')
        out.append('\t\tSome(d) => out.push_str(d),')
        out.append('\t\tNone => {')
        out.append("\t\t\tout.push_str(\"We encountered an unexpected error. Please try again or return to the home page. If you're a developer, you can find \");")
        out.append('\t\t\tout.push_str(&format!(r#"<a href=\'https://better-auth.com/docs/reference/errors/{}\' target=\'_blank\' rel="noopener noreferrer" style=\'color: var(--foreground); text-decoration: underline;\'>more information about the error</a>."#, encode_uri_component(code)));')
        out.append('\t\t}')
        out.append('\t}'); return
    raise SystemExit("unhandled expr: " + e)

parse(tpl)
print('''//! The `/error` page markup, generated from upstream's `routes/error.ts`
//! template by `parity/gen/error_page.py`. Do not edit by hand.

use serde_json::Value;

use crate::url::encode_uri_component;

fn pick<'a>(custom: &'a Value, group: &str, key: &str, default: &'a str) -> &'a str {
	custom.get(group).and_then(|g| g.get(key)).and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or(default)
}

fn flag(custom: &Value, key: &str) -> bool {
	custom.get(key).is_some_and(crate::db::schema::truthy)
}

/// `sanitize`: escapes HTML, leaving existing entities alone.
pub fn sanitize(input: &str) -> String {
	let s = input.replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\\'', "&#39;");
	let mut out = String::with_capacity(s.len());
	let b = s.as_bytes();
	let mut i = 0;
	while i < b.len() {
		if b[i] == b'&' {
			let rest = &s[i + 1..];
			let entity = ["amp;", "lt;", "gt;", "quot;", "#39;"].iter().any(|e| rest.starts_with(e))
				|| rest.strip_prefix("#x").is_some_and(|r| {
					let n = r.bytes().take_while(u8::is_ascii_hexdigit).count();
					n > 0 && r.as_bytes().get(n) == Some(&b';')
				})
				|| rest.strip_prefix('#').is_some_and(|r| {
					let n = r.bytes().take_while(u8::is_ascii_digit).count();
					n > 0 && r.as_bytes().get(n) == Some(&b';')
				});
			out.push_str(if entity { "&" } else { "&amp;" });
			i += 1;
			continue;
		}
		let ch = s[i..].chars().next().unwrap();
		out.push(ch);
		i += ch.len_utf8();
	}
	out
}

/// The page for `code` with an optional (sanitized) `description`.
pub fn render(custom: &Value, code: &str, description: Option<&str>) -> String {
	let mut out = String::new();''')
print('\n'.join(out))
print('''	out
}''')
