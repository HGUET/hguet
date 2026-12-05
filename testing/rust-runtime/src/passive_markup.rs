//! Fail-closed validation of the deliberately restricted generated HTML dialect.
use crate::{require, Result};
use std::collections::{BTreeMap, BTreeSet};

const TAGS: &[&str] = &[
    "html", "head", "meta", "title", "style", "body", "main", "header", "section", "footer", "p",
    "h1", "h2", "h3", "h4", "nav", "a", "dl", "dt", "dd", "div", "span", "table", "thead", "tbody",
    "tr", "th", "td", "article", "strong", "small", "code", "ul", "li", "details", "summary",
];

const ATTRS: &[&str] = &[
    "lang",
    "charset",
    "name",
    "content",
    "http-equiv",
    "class",
    "id",
    "href",
    "aria-hidden",
    "aria-label",
    "scope",
    "open",
];

// This is not a general HTML parser or sanitizer. Only the exact quoted,
// balanced, non-executable dialect emitted by HGUET is accepted.
pub(crate) fn verify(html: &str) -> Result<usize> {
    let mut rest = html
        .strip_prefix("<!doctype html>")
        .ok_or("missing doctype")?;
    let mut stack = Vec::new();
    let mut ids = BTreeSet::new();
    let mut links = Vec::new();
    let mut csp = false;
    let mut roots = 0;
    while !rest.is_empty() {
        let Some(start) = rest.find('<') else {
            require(rest.trim().is_empty(), "trailing HTML text")?;
            break;
        };
        if stack.is_empty() {
            require(rest[..start].trim().is_empty(), "text outside root")?;
        }
        rest = &rest[start + 1..];
        if let Some(close) = rest.strip_prefix('/') {
            let end = close.find('>').ok_or("unterminated closing tag")?;
            require(stack.pop() == Some(&close[..end]), "unbalanced HTML")?;
            rest = &close[end + 1..];
            continue;
        }
        let end = rest
            .find(|c: char| c.is_ascii_whitespace() || c == '>')
            .ok_or("unterminated tag")?;
        let tag = &rest[..end];
        require(TAGS.contains(&tag), format!("disallowed tag {tag}"))?;
        rest = &rest[end..];
        let mut attrs = BTreeMap::new();
        loop {
            rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
            if let Some(next) = rest.strip_prefix('>') {
                rest = next;
                break;
            }
            let end = rest
                .find(|c: char| c.is_ascii_whitespace() || c == '=' || c == '>')
                .ok_or("unterminated attribute")?;
            let key = &rest[..end];
            require(ATTRS.contains(&key), format!("disallowed attribute {key}"))?;
            rest = rest[end..].trim_start_matches(|c: char| c.is_ascii_whitespace());
            let value;
            if let Some(next) = rest.strip_prefix('=') {
                let quoted = next
                    .trim_start_matches(|c: char| c.is_ascii_whitespace())
                    .strip_prefix('"')
                    .ok_or("unquoted attribute")?;
                let end = quoted.find('"').ok_or("unterminated attribute value")?;
                value = &quoted[..end];
                require(
                    !value.contains(['<', '&']) && !value.chars().any(char::is_control),
                    "unsafe attribute encoding",
                )?;
                rest = &quoted[end + 1..];
                require(
                    rest.starts_with('>') || rest.starts_with(|c: char| c.is_ascii_whitespace()),
                    "missing attribute separator",
                )?;
            } else {
                require(
                    tag == "details" && key == "open",
                    "unexpected boolean attribute",
                )?;
                value = "";
            }
            require(attrs.insert(key, value).is_none(), "duplicate attribute")?;
        }
        if stack.is_empty() {
            roots += 1;
            require(tag == "html" && roots == 1, "invalid root")?;
        }
        if let Some(id) = attrs.get("id") {
            require(!id.is_empty() && ids.insert(*id), "duplicate or empty ID")?;
        }
        if let Some(href) = attrs.get("href") {
            let fragment = href.strip_prefix('#').ok_or("external link")?;
            require(tag == "a" && !fragment.is_empty(), "invalid fragment link")?;
            links.push(fragment);
        }
        if let Some(equiv) = attrs.get("http-equiv") {
            require(
                tag == "meta" && equiv.eq_ignore_ascii_case("content-security-policy") && !csp,
                "unexpected http-equiv",
            )?;
            let policy = attrs.get("content").ok_or("missing CSP")?;
            require(
                policy.split(';').any(|s| s.trim() == "default-src 'none'"),
                "missing deny-by-default CSP",
            )?;
            // Require exactly the emitted policy, including all restrictions.
            require(*policy == "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; object-src 'none'", "unexpected CSP directives")?;
            csp = true;
        }
        if tag == "style" {
            let end = rest.find("</style>").ok_or("unterminated stylesheet")?;
            let css = rest[..end].to_ascii_lowercase();
            require(
                !css.contains("url(")
                    && !css.contains("@import")
                    && !css.contains('\\')
                    && !css.contains('<'),
                "unexpected active CSS",
            )?;
            rest = &rest[end + "</style>".len()..];
        } else if tag != "meta" {
            stack.push(tag);
        }
    }
    require(
        stack.is_empty() && roots == 1 && csp,
        "missing root, close or CSP",
    )?;
    for id in ["analysis", "limitations", "evidence"] {
        require(ids.contains(id), format!("missing section {id}"))?;
    }
    require(
        links.iter().all(|link| ids.contains(link)),
        "broken evidence link",
    )?;
    Ok(links.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    const HTML: &str = "<!doctype html><html><head><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; object-src 'none'\"></head><body><main><section id=\"analysis\"><a href=\"#evidence\">Evidence</a></section><section id=\"limitations\"></section><section id=\"evidence\"></section></main></body></html>";

    #[test]
    fn rejects_active_and_broken_markup() {
        assert_eq!(verify(HTML).unwrap(), 1);
        for bad in [
            HTML.replace("Evidence</a>", "<script>alert(1)</script></a>"),
            HTML.replace("href=\"#evidence\"", "href=\"https://example.com\""),
            HTML.replace("href=\"#evidence\"", "href=\"#missing\""),
            HTML.replace("href=\"#evidence\"", "href=\"&#35;evidence\""),
            HTML.replace("href=\"#evidence\"", "onclick=\"x\" href=\"#evidence\""),
            HTML.replace("id=\"limitations\"", "id=\"analysis\""),
            HTML.replace("</main>", ""),
            HTML.replace(
                "</head>",
                "<meta http-equiv=\"refresh\" content=\"0\"></head>",
            ),
            HTML.replace(
                "</head>",
                "<style>@import 'https://example.com';</style></head>",
            ),
        ] {
            assert!(verify(&bad).is_err(), "{bad}");
        }
    }
}
