//! The `/error` page markup, generated from upstream's `routes/error.ts`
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
	let s = input.replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;");
	let mut out = String::with_capacity(s.len());
	let b = s.as_bytes();
	let mut i = 0;
	while i < b.len() {
		if b[i] == b'&' {
			let rest = &s[i + 1..];
			// `&#123;` or `&#x7b;`: digits of `digit`, then `;`.
			let numeric = |r: &str, digit: fn(&u8) -> bool| {
				let n = r.bytes().take_while(digit).count();
				n > 0 && r.as_bytes().get(n) == Some(&b';')
			};
			let entity = ["amp;", "lt;", "gt;", "quot;", "#39;"].iter().any(|e| rest.starts_with(e))
				|| rest.strip_prefix("#x").is_some_and(|r| numeric(r, u8::is_ascii_hexdigit))
				|| rest.strip_prefix('#').is_some_and(|r| numeric(r, u8::is_ascii_digit));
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
	let mut out = String::new();
	out.push_str(
		r##"<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Error</title>
    <style>
      * {
        box-sizing: border-box;
      }
      body {
        font-family: "##,
	);
	out.push_str(pick(
		custom,
		"font",
		"defaultFamily",
		r#"-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif"#,
	));
	out.push_str(
		r##";
        background: "##,
	);
	out.push_str(pick(custom, "colors", "background", r#"var(--background)"#));
	out.push_str(
		r##";
        color: var(--foreground);
        margin: 0;
      }
      :root,
      :host {
        --spacing: 0.25rem;
        --container-md: 28rem;
        --text-sm: "##,
	);
	out.push_str(pick(custom, "size", "textSm", r#"0.875rem"#));
	out.push_str(
		r##";
        --text-sm--line-height: calc(1.25 / 0.875);
        --text-2xl: "##,
	);
	out.push_str(pick(custom, "size", "text2xl", r#"1.5rem"#));
	out.push_str(
		r##";
        --text-2xl--line-height: calc(2 / 1.5);
        --text-4xl: "##,
	);
	out.push_str(pick(custom, "size", "text4xl", r#"2.25rem"#));
	out.push_str(
		r##";
        --text-4xl--line-height: calc(2.5 / 2.25);
        --text-6xl: "##,
	);
	out.push_str(pick(custom, "size", "text6xl", r#"3rem"#));
	out.push_str(
		r##";
        --text-6xl--line-height: 1;
        --font-weight-medium: 500;
        --font-weight-semibold: 600;
        --font-weight-bold: 700;
        --default-transition-duration: 150ms;
        --default-transition-timing-function: cubic-bezier(0.4, 0, 0.2, 1);
        --radius: "##,
	);
	out.push_str(pick(custom, "size", "radiusSm", r#"0.625rem"#));
	out.push_str(
		r##";
        --default-mono-font-family: "##,
	);
	out.push_str(pick(custom, "font", "monoFamily", r#"var(--font-geist-mono)"#));
	out.push_str(
		r##";
        --primary: "##,
	);
	out.push_str(pick(custom, "colors", "primary", r#"black"#));
	out.push_str(
		r##";
        --primary-foreground: "##,
	);
	out.push_str(pick(custom, "colors", "primaryForeground", r#"white"#));
	out.push_str(
		r##";
        --background: "##,
	);
	out.push_str(pick(custom, "colors", "background", r#"white"#));
	out.push_str(
		r##";
        --foreground: "##,
	);
	out.push_str(pick(custom, "colors", "foreground", r#"oklch(0.271 0 0)"#));
	out.push_str(
		r##";
        --border: "##,
	);
	out.push_str(pick(custom, "colors", "border", r#"oklch(0.89 0 0)"#));
	out.push_str(
		r##";
        --destructive: "##,
	);
	out.push_str(pick(custom, "colors", "destructive", r#"oklch(0.55 0.15 25.723)"#));
	out.push_str(
		r##";
        --muted-foreground: "##,
	);
	out.push_str(pick(custom, "colors", "mutedForeground", r#"oklch(0.545 0 0)"#));
	out.push_str(
		r##";
        --corner-border: "##,
	);
	out.push_str(pick(custom, "colors", "cornerBorder", r#"#404040"#));
	out.push_str(
		r##";
      }

      button, .btn {
        cursor: pointer;
        background: none;
        border: none;
        color: inherit;
        font: inherit;
        transition: all var(--default-transition-duration)
          var(--default-transition-timing-function);
      }
      button:hover, .btn:hover {
        opacity: 0.8;
      }

      @media (prefers-color-scheme: dark) {
        :root,
        :host {
          --primary: "##,
	);
	out.push_str(pick(custom, "colors", "primary", r#"white"#));
	out.push_str(
		r##";
          --primary-foreground: "##,
	);
	out.push_str(pick(custom, "colors", "primaryForeground", r#"black"#));
	out.push_str(
		r##";
          --background: "##,
	);
	out.push_str(pick(custom, "colors", "background", r#"oklch(0.15 0 0)"#));
	out.push_str(
		r##";
          --foreground: "##,
	);
	out.push_str(pick(custom, "colors", "foreground", r#"oklch(0.98 0 0)"#));
	out.push_str(
		r##";
          --border: "##,
	);
	out.push_str(pick(custom, "colors", "border", r#"oklch(0.27 0 0)"#));
	out.push_str(
		r##";
          --destructive: "##,
	);
	out.push_str(pick(custom, "colors", "destructive", r#"oklch(0.65 0.15 25.723)"#));
	out.push_str(
		r##";
          --muted-foreground: "##,
	);
	out.push_str(pick(custom, "colors", "mutedForeground", r#"oklch(0.65 0 0)"#));
	out.push_str(
		r##";
          --corner-border: "##,
	);
	out.push_str(pick(custom, "colors", "cornerBorder", r#"#a0a0a0"#));
	out.push_str(
		r##";
        }
      }
      @media (max-width: 640px) {
        :root, :host {
          --text-6xl: 2.5rem;
          --text-2xl: 1.25rem;
          --text-sm: 0.8125rem;
        }
      }
      @media (max-width: 480px) {
        :root, :host {
          --text-6xl: 2rem;
          --text-2xl: 1.125rem;
        }
      }
    </style>
  </head>
  <body style="width: 100vw; min-height: 100vh; overflow-x: hidden; overflow-y: auto;">
    <div
        style="
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            gap: 1.5rem;
            position: relative;
            width: 100%;
            min-height: 100vh;
            padding: 1rem;
        "
        >
"##,
	);
	if !flag(custom, "disableBackgroundGrid") {
		out.push_str(
			r##"
      <div
        style="
          position: absolute;
          inset: 0;
          background-image: linear-gradient(to right, "##,
		);
		out.push_str(pick(custom, "colors", "gridColor", r#"var(--border)"#));
		out.push_str(
			r##" 1px, transparent 1px),
            linear-gradient(to bottom, "##,
		);
		out.push_str(pick(custom, "colors", "gridColor", r#"var(--border)"#));
		out.push_str(
			r##" 1px, transparent 1px);
          background-size: 40px 40px;
          opacity: 0.6;
          pointer-events: none;
          width: 100vw;
          height: 100vh;
        "
      ></div>
      <div
        style="
          position: absolute;
          inset: 0;
          display: flex;
          align-items: center;
          justify-content: center;
          background: "##,
		);
		out.push_str(pick(custom, "colors", "background", r#"var(--background)"#));
		out.push_str(
			r##";
          mask-image: radial-gradient(ellipse at center, transparent 20%, black);
          -webkit-mask-image: radial-gradient(ellipse at center, transparent 20%, black);
          pointer-events: none;
        "
      ></div>
"##,
		);
	}
	out.push_str(
		r##"

<div
  style="
    position: relative;
    z-index: 10;
    border: 2px solid var(--border);
    background: "##,
	);
	out.push_str(pick(custom, "colors", "cardBackground", r#"var(--background)"#));
	out.push_str(
		r##";
    padding: 1.5rem;
    max-width: 42rem;
    width: 100%;
  "
>
    "##,
	);
	if !flag(custom, "disableCornerDecorations") {
		out.push_str(
			r##"
        <!-- Corner decorations -->
        <div
          style="
            position: absolute;
            top: -2px;
            left: -2px;
            width: 2rem;
            height: 2rem;
            border-top: 4px solid var(--corner-border);
            border-left: 4px solid var(--corner-border);
          "
        ></div>
        <div
          style="
            position: absolute;
            top: -2px;
            right: -2px;
            width: 2rem;
            height: 2rem;
            border-top: 4px solid var(--corner-border);
            border-right: 4px solid var(--corner-border);
          "
        ></div>
  
        <div
          style="
            position: absolute;
            bottom: -2px;
            left: -2px;
            width: 2rem;
            height: 2rem;
            border-bottom: 4px solid var(--corner-border);
            border-left: 4px solid var(--corner-border);
          "
        ></div>
        <div
          style="
            position: absolute;
            bottom: -2px;
            right: -2px;
            width: 2rem;
            height: 2rem;
            border-bottom: 4px solid var(--corner-border);
            border-right: 4px solid var(--corner-border);
          "
        ></div>"##,
		);
	}
	out.push_str(
		r##"

        <div style="text-align: center; margin-bottom: 1.5rem;">
          <div style="margin-bottom: 1.5rem;">
            <div
              style="
                display: inline-block;
                border: 2px solid "##,
	);
	out.push_str(if flag(custom, "disableTitleBorder") { "transparent" } else { pick(custom, "colors", "titleBorder", "var(--destructive)") });
	out.push_str(
		r##";
                padding: 0.375rem 1rem;
              "
            >
              <h1
                style="
                  font-size: var(--text-6xl);
                  font-weight: var(--font-weight-semibold);
                  color: "##,
	);
	out.push_str(pick(custom, "colors", "titleColor", r#"var(--foreground)"#));
	out.push_str(
		r##";
                  letter-spacing: -0.02em;
                  margin: 0;
                "
              >
                ERROR
              </h1>
            </div>
            <div
              style="
                height: 2px;
                background-color: var(--border);
                width: calc(100% + 3rem);
                margin-left: -1.5rem;
                margin-top: 1.5rem;
              "
            ></div>
          </div>

          <h2
            style="
              font-size: var(--text-2xl);
              font-weight: var(--font-weight-semibold);
              color: var(--foreground);
              margin: 0 0 1rem;
            "
          >
            Something went wrong
          </h2>

          <div
            style="
                display: inline-flex;
                align-items: center;
                gap: 0.5rem;
                border: 2px solid var(--border);
                background-color: var(--muted);
                padding: 0.375rem 0.75rem;
                margin: 0 0 1rem;
                flex-wrap: wrap;
                justify-content: center;
            "
            >
            <span
                style="
                font-size: 0.75rem;
                color: var(--muted-foreground);
                font-weight: var(--font-weight-semibold);
                "
            >
                CODE:
            </span>
            <span
                style="
                font-size: var(--text-sm);
                font-family: var(--default-mono-font-family, monospace);
                color: var(--foreground);
                word-break: break-all;
                "
            >
                "##,
	);
	out.push_str(&sanitize(code));
	out.push_str(
		r##"
            </span>
            </div>

          <p
            style="
              color: var(--muted-foreground);
              max-width: 28rem;
              margin: 0 auto;
              font-size: var(--text-sm);
              line-height: 1.5;
              text-wrap: pretty;
            "
          >
            "##,
	);
	match description {
		Some(d) => out.push_str(d),
		None => {
			out.push_str("We encountered an unexpected error. Please try again or return to the home page. If you're a developer, you can find ");
			out.push_str(&format!(r#"<a href='https://better-auth.com/docs/reference/errors/{}' target='_blank' rel="noopener noreferrer" style='color: var(--foreground); text-decoration: underline;'>more information about the error</a>."#, encode_uri_component(code)));
		}
	}
	out.push_str(
		r##"
          </p>
        </div>

        <div
          style="
            display: flex;
            gap: 0.75rem;
            margin-top: 1.5rem;
            justify-content: center;
            flex-wrap: wrap;
          "
        >
          <a
            href="/"
            style="
              text-decoration: none;
            "
          >
            <div
              style="
                border: 2px solid var(--border);
                background: var(--primary);
                color: var(--primary-foreground);
                padding: 0.5rem 1rem;
                border-radius: 0;
                white-space: nowrap;
              "
              class="btn"
            >
              Go Home
            </div>
          </a>
          <a
            href="https://better-auth.com/docs/reference/errors/"##,
	);
	out.push_str(&encode_uri_component(code));
	out.push_str(r##"?askai="##);
	out.push_str(&encode_uri_component(&format!("What does the error code {code} mean?")));
	out.push_str(
		r##""
            target="_blank"
            rel="noopener noreferrer"
            style="
              text-decoration: none;
            "
          >
            <div
              style="
                border: 2px solid var(--border);
                background: transparent;
                color: var(--foreground);
                padding: 0.5rem 1rem;
                border-radius: 0;
                white-space: nowrap;
              "
              class="btn"
            >
              Ask AI
            </div>
          </a>
        </div>
      </div>
    </div>
  </body>
</html>"##,
	);
	out
}
