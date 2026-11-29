use crate::error::ReachError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredRoute {
    pub hostname: String,
    pub service: String,
}

pub fn is_opencode_hostname(host: &str) -> bool {
    let host = normalize_host(host);
    host == "opencode" || host.starts_with("opencode.")
}

pub fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// `opencode.example.com` becomes `agentlink.example.com`. The zone is never hard-coded.
pub fn hub_host_from_opencode(host: &str) -> Option<String> {
    let host = normalize_host(host);
    let rest = host.strip_prefix("opencode.")?;
    if rest.is_empty() || rest.contains('/') || rest.contains(' ') {
        return None;
    }
    Some(format!("agentlink.{rest}"))
}

pub fn hub_host_from_zone(zone: &str) -> Result<String, ReachError> {
    let zone = normalize_host(zone);
    if zone.is_empty() || zone.contains('/') || zone.contains(' ') || zone.starts_with('.') {
        return Err(ReachError::message("domain is not a usable DNS name"));
    }
    if zone.starts_with("agentlink.") {
        return Ok(zone);
    }
    Ok(format!("agentlink.{zone}"))
}

/// Insert Agent Link hostnames without rewriting existing OpenCode routes.
/// Returns the original string unchanged when nothing needs to be added.
pub fn upsert_ingress(original: &str, additions: &[DesiredRoute]) -> Result<String, ReachError> {
    for route in additions {
        if is_opencode_hostname(&route.hostname) {
            return Err(ReachError::ProtectedRoute {
                hostname: route.hostname.clone(),
            });
        }
    }
    if original.trim().is_empty() {
        return Ok(render_ingress_block(additions, true, "  "));
    }
    let nl = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let trailing = original.ends_with('\n');
    let mut lines: Vec<String> = original
        .split('\n')
        .map(|line| line.trim_end_matches('\r').to_string())
        .collect();
    if trailing && lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    let Some(ingress_at) = lines.iter().position(|line| {
        let trimmed = line.trim();
        trimmed == "ingress:" || trimmed.starts_with("ingress:")
    }) else {
        let mut next = original.trim_end().to_string();
        next.push_str(nl);
        next.push_str(nl);
        next.push_str(&render_ingress_block(additions, true, "  "));
        if !trailing && !next.ends_with(nl) {
            next.push_str(nl);
        }
        return Ok(next);
    };

    let mut prelude = lines[..=ingress_at].to_vec();
    let mut index = ingress_at + 1;
    while index < lines.len() && !is_item_start(&lines[index]) {
        if is_top_level(&lines[index]) {
            break;
        }
        prelude.push(lines[index].clone());
        index += 1;
    }
    let mut items = Vec::new();
    while index < lines.len() && is_item_start(&lines[index]) {
        let start = index;
        index += 1;
        while index < lines.len() && !is_item_start(&lines[index]) {
            if is_top_level(&lines[index]) {
                break;
            }
            index += 1;
        }
        items.push(parse_item(lines[start..index].to_vec()));
    }
    let post = lines[index..].to_vec();

    let mut changed = false;
    for addition in additions {
        if let Some(existing) = items
            .iter_mut()
            .find(|item| hosts_equal(item.hostname.as_deref(), &addition.hostname))
        {
            let same = existing
                .service
                .as_deref()
                .map(|service| service.trim() == addition.service)
                .unwrap_or(false);
            if same {
                continue;
            }
            if is_opencode_hostname(existing.hostname.as_deref().unwrap_or("")) {
                return Err(ReachError::ProtectedRoute {
                    hostname: addition.hostname.clone(),
                });
            }
            if normalize_host(&addition.hostname).starts_with("agentlink.") {
                let indent = item_indent(&existing.lines);
                existing.lines = render_item(addition, &indent);
                existing.service = Some(addition.service.clone());
                changed = true;
                continue;
            }
            return Err(ReachError::message(format!(
                "hostname {} is already routed to a different service",
                addition.hostname
            )));
        }
        changed = true;
    }
    if !changed
        && additions.iter().all(|addition| {
            items
                .iter()
                .any(|item| hosts_equal(item.hostname.as_deref(), &addition.hostname))
        })
    {
        return Ok(original.to_string());
    }

    let indent = items
        .iter()
        .find_map(|item| {
            item.lines
                .first()
                .map(|line| item_indent(std::slice::from_ref(line)))
        })
        .unwrap_or_else(|| "  ".to_string());
    let mut rendered_items: Vec<Vec<String>> = Vec::new();
    let mut catch_all: Option<Vec<String>> = None;
    for item in items {
        if item.hostname.is_none() {
            catch_all = Some(item.lines);
        } else {
            rendered_items.push(item.lines);
        }
    }
    for addition in additions {
        let present = rendered_items.iter().any(|lines| {
            lines.iter().any(|line| {
                line_value(line, "hostname")
                    .map(|host| hosts_equal(Some(&host), &addition.hostname))
                    .unwrap_or(false)
            })
        });
        if !present {
            rendered_items.push(render_item(addition, &indent));
        }
    }
    if catch_all.is_none() {
        catch_all = Some(vec![format!("{indent}- service: http_status:404")]);
        changed = true;
    }
    if !changed {
        return Ok(original.to_string());
    }

    let mut out_lines = prelude;
    for item in rendered_items {
        out_lines.extend(item);
    }
    if let Some(catch_all) = catch_all {
        out_lines.extend(catch_all);
    }
    out_lines.extend(post);
    Ok(join_lines(&out_lines, nl, trailing))
}

pub fn render_named_config(
    tunnel: &str,
    credentials_file: &str,
    routes: &[DesiredRoute],
) -> String {
    let mut body = format!("tunnel: {tunnel}\ncredentials-file: {credentials_file}\n\n");
    body.push_str(&render_ingress_block(routes, true, "  "));
    body
}

fn render_ingress_block(routes: &[DesiredRoute], catch_all: bool, indent: &str) -> String {
    let mut lines = vec!["ingress:".to_string()];
    for route in routes {
        lines.extend(render_item(route, indent));
    }
    if catch_all {
        lines.push(format!("{indent}- service: http_status:404"));
    }
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

fn render_item(route: &DesiredRoute, indent: &str) -> Vec<String> {
    let child = if indent.ends_with('\t') {
        format!("{indent}\t")
    } else {
        format!("{indent}  ")
    };
    vec![
        format!("{indent}- hostname: {}", route.hostname),
        format!("{child}service: {}", route.service),
    ]
}

struct Item {
    lines: Vec<String>,
    hostname: Option<String>,
    service: Option<String>,
}

fn parse_item(lines: Vec<String>) -> Item {
    let hostname = lines.iter().find_map(|line| line_value(line, "hostname"));
    let service = lines.iter().find_map(|line| line_value(line, "service"));
    Item {
        lines,
        hostname,
        service,
    }
}

fn line_value(line: &str, key: &str) -> Option<String> {
    let trimmed = line.trim().trim_start_matches("- ").trim();
    let rest = trimmed.strip_prefix(&format!("{key}:"))?;
    let value = rest.trim().trim_matches('"').trim_matches('\'').to_string();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

fn hosts_equal(left: Option<&str>, right: &str) -> bool {
    left.map(normalize_host) == Some(normalize_host(right))
}

fn is_item_start(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with("- ") || trimmed == "-"
}

fn is_top_level(line: &str) -> bool {
    !line.trim().is_empty() && indent_width(line) == 0 && !line.trim().starts_with('#')
}

fn indent_width(line: &str) -> usize {
    line.chars()
        .take_while(|ch| *ch == ' ' || *ch == '\t')
        .count()
}

fn item_indent(lines: &[String]) -> String {
    lines
        .first()
        .map(|line| {
            line.chars()
                .take_while(|ch| *ch == ' ' || *ch == '\t')
                .collect()
        })
        .unwrap_or_else(|| "  ".to_string())
}

fn join_lines(lines: &[String], nl: &str, trailing: bool) -> String {
    let mut text = lines.join(nl);
    if trailing {
        text.push_str(nl);
    }
    text
}

pub fn remove_owned_routes(original: &str) -> String {
    if original.trim().is_empty() {
        return original.to_string();
    }
    let nl = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let trailing = original.ends_with('\n');
    let mut lines: Vec<String> = original
        .split('\n')
        .map(|line| line.trim_end_matches('\r').to_string())
        .collect();
    if trailing && lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    let mut kept = Vec::new();
    let mut index = 0;
    let mut changed = false;
    while index < lines.len() {
        if is_item_start(&lines[index]) {
            let end = item_end(&lines, index);
            let chunk = &lines[index..end];
            let owned = chunk.iter().any(|line| {
                line_value(line, "hostname")
                    .map(|host| normalize_host(&host).starts_with("agentlink."))
                    .unwrap_or(false)
            });
            let protected = chunk.iter().any(|line| {
                line_value(line, "hostname")
                    .map(|host| is_opencode_hostname(&host))
                    .unwrap_or(false)
            });
            if owned && !protected {
                changed = true;
                index = end;
                continue;
            }
            kept.extend(chunk.iter().cloned());
            index = end;
        } else {
            kept.push(lines[index].clone());
            index += 1;
        }
    }
    if !changed {
        return original.to_string();
    }
    join_lines(&kept, nl, trailing)
}

fn item_end(lines: &[String], start: usize) -> usize {
    let mut index = start + 1;
    while index < lines.len() && !is_item_start(&lines[index]) {
        if is_top_level(&lines[index]) {
            break;
        }
        index += 1;
    }
    index
}

pub fn tunnel_name(computer: &str) -> String {
    let mut slug = String::new();
    for ch in computer.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-');
    let slug = if slug.is_empty() { "pc" } else { slug };
    format!("agentlink-{slug}").chars().take(50).collect()
}

pub fn find_trycloudflare_url(text: &str) -> Option<String> {
    let mut last = None;
    let mut rest = text;
    while let Some(index) = rest.find("https://") {
        let start = index;
        let end = rest[start..]
            .find(char::is_whitespace)
            .map(|rel| start + rel)
            .unwrap_or(rest.len());
        let url =
            rest[start..end].trim_end_matches(|ch: char| matches!(ch, '.' | ',' | ')' | ']' | '"'));
        if url
            .trim_start_matches("https://")
            .split('/')
            .next()
            .unwrap_or("")
            .ends_with(".trycloudflare.com")
        {
            last = Some(url.to_string());
        }
        rest = &rest[end..];
    }
    last
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGINAL: &str = r#"tunnel: aaaa
credentials-file: C:/Users/me/.cloudflared/aaaa.json

ingress:
  - hostname: opencode.example.com
    service: http://127.0.0.1:39999
  - service: http_status:404
"#;

    #[test]
    fn opencode_route_is_copied_verbatim() {
        let updated = upsert_ingress(
            ORIGINAL,
            &[DesiredRoute {
                hostname: "agentlink.example.com".into(),
                service: "http://127.0.0.1:18766".into(),
            }],
        )
        .unwrap();
        assert!(
            updated
                .contains("hostname: opencode.example.com\n    service: http://127.0.0.1:39999\n"),
            "UPDATED:\n{updated}"
        );
        assert!(updated.contains("tunnel: aaaa\n"));
        assert!(updated.contains("credentials-file: C:/Users/me/.cloudflared/aaaa.json\n"));
        assert!(updated.contains("hostname: agentlink.example.com"));
        assert!(
            updated.find("agentlink.example.com").unwrap()
                < updated.rfind("http_status:404").unwrap()
        );
        let again = upsert_ingress(
            &updated,
            &[DesiredRoute {
                hostname: "agentlink.example.com".into(),
                service: "http://127.0.0.1:18766".into(),
            }],
        )
        .unwrap();
        assert_eq!(again, updated);
    }

    #[test]
    fn changing_an_opencode_route_is_rejected() {
        let err = upsert_ingress(
            ORIGINAL,
            &[DesiredRoute {
                hostname: "opencode.example.com".into(),
                service: "http://127.0.0.1:1".into(),
            }],
        )
        .unwrap_err();
        assert!(matches!(err, ReachError::ProtectedRoute { .. }));
    }

    #[test]
    fn hub_hostname_comes_from_the_existing_name() {
        assert_eq!(
            hub_host_from_opencode("opencode.example.com").as_deref(),
            Some("agentlink.example.com")
        );
        assert!(hub_host_from_opencode("example.com").is_none());
    }
}
