//! Branches put back together: the recorded calls of one function that went
//! different ways at a data branch on its top level become one function with
//! an if/else there, each arm what the calls that went that way ran (AES's
//! xtime: `if x >= 256 then x ~ 0x11B`; a base64 decoder's `if c == "="
//! then return "" end`). Only paths some recorded call took are in it, and
//! every one of those calls is replayed against it; a branch taken one way by
//! every call stays an assert (partial).
use super::emit::{FnText, GuardLine};

#[derive(Clone)]
struct V {
    lines: Vec<String>,
    guards: Vec<GuardLine>,
}

/// One text for all the variants, or None when they differ other than at
/// top-level branches (a loop that ran another number of times, ...).
pub fn merge(texts: &[FnText]) -> Option<FnText> {
    let first = texts.first()?;
    if texts.iter().all(|t| t.lines == first.lines) {
        return Some(first.clone());
    }
    let n0 = first.lines.len();
    if n0 < 2 {
        return None;
    }
    let mut vs = Vec::new();
    for t in texts {
        let n = t.lines.len();
        if n < 2 || t.lines[0] != first.lines[0] || t.lines[n - 1] != "end" {
            return None;
        }
        let guards = t.guards.iter().filter(|g| g.line >= 1 && g.line < n - 1).map(|g| GuardLine { line: g.line - 1, ..g.clone() }).collect();
        vs.push(V { lines: t.lines[1..n - 1].to_vec(), guards });
    }
    let mut budget = 64u32;
    let body = merge_body(vs, &mut budget)?;
    let mut lines = vec![first.lines[0].clone()];
    lines.extend(body.lines);
    lines.push("end".into());
    let guards: Vec<GuardLine> = body.guards.into_iter().map(|g| GuardLine { line: g.line + 1, ..g }).collect();
    // The branches still one way: (source line, condition) from the comment above each assert.
    let mut branches = Vec::new();
    for g in &guards {
        let line = g.line.checked_sub(1).and_then(|i| lines.get(i)).and_then(|l| l.trim_start().strip_prefix("-- branch (L")).and_then(|r| r.split(')').next()).and_then(|x| x.parse::<u32>().ok()).unwrap_or(0);
        branches.push((line, super::emit::branch_text(&g.cond, &g.why)));
    }
    let mut out = FnText { lines, branches, guards, ..first.clone() };
    for t in &texts[1..] {
        for o in &t.opaque {
            if !out.opaque.contains(o) {
                out.opaque.push(o.clone());
            }
        }
        for x in &t.tables {
            if !out.tables.contains(x) {
                out.tables.push(*x);
            }
        }
        for x in &t.states {
            if !out.states.contains(x) {
                out.states.push(*x);
            }
        }
        for x in &t.loops {
            if !out.loops.contains(x) {
                out.loops.push(x.clone());
            }
        }
        for x in &t.guesses {
            if !out.guesses.contains(x) {
                out.guesses.push(x.clone());
            }
        }
        for x in &t.unrolled {
            if !out.unrolled.contains(x) {
                out.unrolled.push(x.clone());
            }
        }
        out.nstmts = out.nstmts.max(t.nstmts);
    }
    Some(out)
}

fn indent(lines: &[String]) -> Vec<String> {
    lines.iter().map(|l| if l.is_empty() { String::new() } else { format!("\t{l}") }).collect()
}

fn merge_body(vs: Vec<V>, budget: &mut u32) -> Option<V> {
    if *budget == 0 {
        return None;
    }
    *budget -= 1;
    let mut uniq: Vec<V> = Vec::new();
    for v in vs {
        if !uniq.iter().any(|u| u.lines == v.lines) {
            uniq.push(v);
        }
    }
    if uniq.len() == 1 {
        return uniq.pop();
    }
    // Where they part: the same branch's assert (its comment line is the same both ways).
    let n = uniq.iter().map(|v| v.lines.len()).min()?;
    let mut k = 0;
    while k < n && uniq.iter().all(|v| v.lines[k] == uniq[0].lines[k]) {
        k += 1;
    }
    if k == 0 || k >= n {
        return None;
    }
    if !uniq[0].lines[k - 1].starts_with("\t-- branch (L") {
        return None;
    }
    let g0 = uniq[0].guards.iter().find(|g| g.line == k)?.clone();
    let mut yes: Vec<V> = Vec::new();
    let mut no: Vec<V> = Vec::new();
    for v in &uniq {
        // (the top level of the function only: an arm ends the function)
        if !v.lines[k].starts_with("\tassert(") {
            return None;
        }
        let g = v.guards.iter().find(|g| g.line == k)?;
        if g.proto != g0.proto || g.pc != g0.pc {
            return None;
        }
        let rest = V {
            lines: v.lines[k + 1..].to_vec(),
            guards: v.guards.iter().filter(|x| x.line > k).map(|x| GuardLine { line: x.line - k - 1, ..x.clone() }).collect(),
        };
        if g.cond == g0.cond {
            yes.push(rest);
        } else if g.cond == g0.other {
            no.push(rest);
        } else {
            return None;
        }
    }
    if yes.is_empty() || no.is_empty() {
        return None;
    }
    let a = merge_body(yes, budget)?;
    let b = merge_body(no, budget)?;
    let mut lines: Vec<String> = uniq[0].lines[..k - 1].to_vec();
    let mut guards: Vec<GuardLine> = uniq[0].guards.iter().filter(|g| g.line < k - 1).cloned().collect();
    lines.push(format!("\tif {} then", g0.cond));
    let at = lines.len();
    guards.extend(a.guards.iter().map(|g| GuardLine { line: g.line + at, ..g.clone() }));
    lines.extend(indent(&a.lines));
    if !b.lines.is_empty() {
        lines.push("\telse".into());
        let at = lines.len();
        guards.extend(b.guards.iter().map(|g| GuardLine { line: g.line + at, ..g.clone() }));
        lines.extend(indent(&b.lines));
    }
    lines.push("\tend".into());
    Some(V { lines, guards })
}
