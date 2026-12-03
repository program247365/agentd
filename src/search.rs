//! `agentd search` and `agentd show`: the browser's search from the command
//! line, shaped so a coding agent can query its own history. Both read only
//! the view (view.sqlite), which is built from the redacted archive, so
//! nothing printed here ever holds a secret, only its marker.

use crate::config::Config;
use crate::view::{self, Query, SessionRow, MARK_CLOSE, MARK_OPEN};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::path::Path;

/// How a matched term is set off in a snippet: Markdown bold, which reads
/// plainly in a terminal and to a model alike.
const HIT: &str = "**";
/// Events of context shown before the matching one.
const LEAD: i64 = 2;

/// `machine:kind:rel_path`, one string an agent can hand back to `show`.
/// machine is sanitized and kind is fixed, so neither holds a ':'; a
/// rel_path may, and keeps it (splitn).
pub fn make_ref(machine: &str, kind: &str, rel: &str) -> String {
    format!("{machine}:{kind}:{rel}")
}

pub fn parse_ref(r: &str) -> Result<(String, String, String)> {
    let mut p = r.splitn(3, ':');
    match (p.next(), p.next(), p.next()) {
        (Some(m), Some(k), Some(rel)) if !m.is_empty() && !k.is_empty() && !rel.is_empty() => {
            Ok((m.into(), k.into(), rel.into()))
        }
        _ => bail!(
            "not a session ref: {r:?} (expected machine:kind:path, as `agentd search` prints)"
        ),
    }
}

/// Single-quoted for a POSIX shell.
fn sh(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// `7d`, `12h`, `2weeks` (ago), or a date / RFC 3339 time, as the RFC 3339
/// lower bound the view compares against.
pub fn parse_since(s: &str, now_ms: i64) -> Result<String> {
    if let Ok(d) = humantime::parse_duration(s) {
        return Ok(crate::dolt::iso(now_ms - d.as_millis() as i64));
    }
    let date = s.get(..10).unwrap_or("");
    let ok = date.len() == 10
        && date.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        });
    if !ok {
        bail!("--since {s:?}: give a duration like 7d or 12h, or a date like 2026-11-01");
    }
    Ok(s.to_string())
}

pub fn plain_snippet(s: &str) -> String {
    s.replace(MARK_OPEN, HIT).replace(MARK_CLOSE, HIT)
}

#[derive(Debug, Serialize)]
pub struct Hit {
    #[serde(rename = "ref")]
    pub reference: String,
    pub machine: String,
    pub kind: String,
    /// session, subagent or memory
    pub shape: String,
    pub title: String,
    pub cwd: String,
    pub models: Vec<String>,
    pub started_at: String,
    pub updated_at: String,
    pub messages: i64,
    /// matching events in this file
    pub hits: i64,
    /// the best-matching event; `show --from` starts a little before it
    pub hit_idx: i64,
    pub snippet: String,
    /// the agent's own file is still on this Mac's disk
    pub on_disk: bool,
    /// the command that opens this hit
    pub show: String,
}

#[derive(Debug, Serialize)]
pub struct Results {
    pub query: String,
    pub total: usize,
    pub page: usize,
    pub pages: usize,
    pub machine: String,
    /// when the view was last refreshed (the scheduled `agentd run`)
    pub indexed_at: Option<String>,
    pub results: Vec<Hit>,
}

fn hit(r: SessionRow) -> Hit {
    let reference = make_ref(&r.machine, &r.kind, &r.rel_path);
    let hit_idx = r.hit_idx.unwrap_or(0);
    Hit {
        show: format!(
            "agentd show {} --from {}",
            sh(&reference),
            (hit_idx - LEAD).max(0)
        ),
        reference,
        hits: r.hits.unwrap_or(0),
        hit_idx,
        snippet: plain_snippet(r.snippet.as_deref().unwrap_or("")),
        machine: r.machine,
        kind: r.kind,
        shape: r.shape,
        title: r.title,
        cwd: r.cwd,
        models: r.models,
        started_at: r.started_at,
        updated_at: r.updated_at,
        messages: r.messages,
        on_disk: r.on_disk,
    }
}

fn need_view(db: &Path) -> Result<()> {
    if !db.exists() {
        bail!("no archive yet: run `agentd run`");
    }
    Ok(())
}

pub fn search(cfg: &Config, db: &Path, q: &Query) -> Result<Results> {
    need_view(db)?;
    let text = q.q.clone().unwrap_or_default();
    if view::match_query(&text).is_none() {
        bail!("nothing to search for: give at least one word");
    }
    let page = view::list(cfg, db, q)?;
    Ok(Results {
        query: text,
        total: page.total,
        page: page.page,
        pages: page.pages,
        machine: page.machine,
        indexed_at: view::indexed_at(db),
        results: page.sessions.into_iter().map(hit).collect(),
    })
}

pub fn print_results(r: &Results) {
    if r.results.is_empty() {
        println!("no matches for {:?}", r.query);
    }
    let first = (r.page - 1) * r.results.len().max(1);
    for (i, h) in r.results.iter().enumerate() {
        let day = h.updated_at.get(..10).unwrap_or(&h.updated_at);
        let gone = if h.machine == r.machine && !h.on_disk && h.shape != "memory" {
            " · deleted by the agent"
        } else {
            ""
        };
        println!(
            "{}. {}\n   {} · {} · {} · {} hit{}{gone}",
            first + i + 1,
            if h.title.is_empty() {
                "(untitled)"
            } else {
                &h.title
            },
            h.kind,
            h.machine,
            day,
            h.hits,
            if h.hits == 1 { "" } else { "s" },
        );
        if !h.cwd.is_empty() {
            println!("   {}", h.cwd);
        }
        println!("   {}", h.snippet.replace('\n', " "));
        println!("   {}\n", h.show);
    }
    if r.pages > 1 {
        println!(
            "page {} of {} ({} files match); --page for more",
            r.page, r.pages, r.total
        );
    }
    if let Some(t) = &r.indexed_at {
        println!("index as of {t}");
    }
}

#[derive(Debug, Serialize)]
pub struct Shown {
    #[serde(rename = "ref")]
    pub reference: String,
    #[serde(flatten)]
    pub page: view::SessionPage,
    /// where the next page starts, if there is one
    pub next: Option<i64>,
}

pub fn show(cfg: &Config, db: &Path, reference: &str, from: i64, limit: i64) -> Result<Shown> {
    need_view(db)?;
    let (m, k, rel) = parse_ref(reference)?;
    let page = view::get(cfg, db, &m, &k, &rel, from, limit)?
        .with_context(|| format!("{reference} isn't in the archive"))?;
    let end = page.offset + page.events.len() as i64;
    Ok(Shown {
        reference: reference.to_string(),
        next: (end < page.session.events).then_some(end),
        page,
    })
}

/// Long tool output is cut to this many characters unless --full.
const CLIP: usize = 2000;

pub fn print_shown(s: &Shown, full: bool) {
    let sess = &s.page.session;
    println!(
        "{}\n{} · {} · {}{}",
        if sess.title.is_empty() {
            "(untitled)"
        } else {
            &sess.title
        },
        sess.kind,
        sess.machine,
        sess.started_at,
        if sess.cwd.is_empty() {
            String::new()
        } else {
            format!(" · {}", sess.cwd)
        }
    );
    println!(
        "events {}–{} of {}\n",
        s.page.offset,
        s.page.offset + s.page.events.len() as i64 - 1,
        sess.events
    );
    for e in &s.page.events {
        let who = match &e.name {
            Some(n) if !n.is_empty() => format!("{} {n}", e.role),
            _ => e.role.clone(),
        };
        println!(
            "[{}] {who}{}{}",
            e.idx,
            if e.error { " (error)" } else { "" },
            if e.ts.is_empty() {
                String::new()
            } else {
                format!("  {}", e.ts)
            }
        );
        let n = e.text.chars().count();
        if full || n <= CLIP {
            println!("{}\n", e.text);
        } else {
            let cut: String = e.text.chars().take(CLIP).collect();
            println!(
                "{cut}\n… ({} more characters; --full shows all)\n",
                n - CLIP
            );
        }
    }
    if let Some(n) = s.next {
        println!("more: agentd show {} --from {n}", sh(&s.reference));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refs_round_trip_even_with_colons_in_the_path() {
        let r = make_ref("mac-a", "claude", "-Users-x/a:b c.jsonl");
        assert_eq!(
            parse_ref(&r).unwrap(),
            (
                "mac-a".into(),
                "claude".into(),
                "-Users-x/a:b c.jsonl".into()
            )
        );
        assert!(parse_ref("mac-a:claude").is_err());
        assert!(parse_ref("::x").is_err());
    }

    #[test]
    fn shell_quoting() {
        assert_eq!(sh("a b"), "'a b'");
        assert_eq!(sh("it's"), r"'it'\''s'");
    }

    #[test]
    fn since_takes_durations_and_dates() {
        let now = 1_767_225_600_000; // 2026-01-01T00:00:00Z
        assert_eq!(parse_since("1d", now).unwrap(), "2025-12-31T00:00:00.000Z");
        assert_eq!(parse_since("2026-11-01", now).unwrap(), "2026-11-01");
        assert_eq!(
            parse_since("2026-11-01T10:00:00Z", now).unwrap(),
            "2026-11-01T10:00:00Z"
        );
        assert!(parse_since("yesterday", now).is_err());
        assert!(parse_since("11/01/2026", now).is_err());
    }

    #[test]
    fn snippets_mark_hits_in_plain_text() {
        let s = format!("ran {MARK_OPEN}cargo{MARK_CLOSE} test");
        assert_eq!(plain_snippet(&s), "ran **cargo** test");
    }
}
