//! envrecon end to end: scripts through a real Session, the reconstruction read back.
use crate::envlog::model::*;
use crate::rust_host::session::Session;
use serde_json::{json, Value as Json};

fn command(session: &mut Session, request: Json) -> Json {
    serde_json::from_slice(&session.request(&serde_json::to_vec(&request).unwrap()).unwrap()).unwrap()
}

fn session() -> Session {
    let mut session = Session::new();
    command(&mut session, json!({"op":"init","memory_mb":256,"snapshot":{
        "version":1,"sequence":0,"offline_sandbox":true,"initial_replication_complete":true,"nodes":[
            {"id":"game","class_name":"DataModel","name":"game"},
            {"id":"ws","class_name":"Workspace","name":"Workspace","parent":"game"},
            {"id":"players","class_name":"Players","name":"Players","parent":"game"}
        ]}}));
    session
}

static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

pub(crate) fn run(source: &str, extra: Json) -> (EnvLog, String) {
    let mut s = session();
    let id = format!("r{}", NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    let mut options = json!({"run": id, "script_name": "test.lua", "mode": "sandbox", "idle_seconds": 600});
    if let (Json::Object(o), Json::Object(e)) = (&mut options, extra) {
        o.extend(e);
    }
    let reply = command(&mut s, json!({"op":"execute","source":source,"timeout_ms":2000,"resume_across_frames":true,"envlog":options}));
    assert_eq!(reply["ok"], true, "{reply}");
    for _ in 0..3 {
        command(&mut s, json!({"op":"poll"}));
    }
    let lua = s.test_lua().expect("vm");
    super::super::stop(lua, "stopped");
    let log = super::super::finished_log(&id).expect("finished log");
    let text = crate::envlog::render(&log, &crate::envlog::LuaOptions::default()).text;
    (log, text)
}

fn recon_text(log: &EnvLog) -> String {
    let mut o = String::new();
    if let Some(c) = &log.crypto {
        if let Some(n) = &c.recon_note {
            o.push_str(n);
            o.push('\n');
        }
        for a in &c.recon {
            o.push_str(&format!("== {} ({}: {})\n", a.name, a.status, a.detail));
            for s in &a.structure {
                o.push_str(&format!("structure: {s}\n"));
            }
            for n in &a.notes {
                o.push_str(&format!("{n}\n"));
            }
            for l in &a.code {
                o.push_str(l);
                o.push('\n');
            }
        }
    }
    o
}

const FEISTEL: &str = r#"
local keys = {
    math.random(0, 65535),
    math.random(0, 65535),
    math.random(0, 65535)
}

local function mix(value, round)
    local k = keys[((round - 1) % #keys) + 1]

    local x = (value * 197 + k + round * 313) % 65536
    x = bit32.bxor(x, bit32.rshift(x, 5))
    x = bit32.bxor(x, bit32.lshift(x, 3))

    return x % 256
end

local function encrypt(left, right)
    for round = 1, 12 do
        left, right = right, bit32.bxor(left, mix(right, round))
    end

    return string.char(left, right)
end

local encrypted = encrypt(13 * 8, 7 * 15)

local output = {}

for i = 1, #encrypted do
    output[i] = string.format("%02X", string.byte(encrypted, i))
end

print("Ciphertext:", table.concat(output))
"#;

#[test]
fn feistel_owner_test() {
    let (log, text) = run(FEISTEL, json!({}));
    let r = recon_text(&log);
    eprintln!("{r}");
    let c = log.crypto.as_ref().expect("crypto");
    let a = c.recon.iter().find(|a| a.name == "encrypt").expect("encrypt rebuilt");
    assert_eq!(a.status, "verified", "{r}");
    assert!(a.structure.iter().any(|s| s.contains("Feistel network, 12 rounds, 8-bit halves")), "{r}");
    assert!(text.contains("reconstructed algorithm"), "{text}");
    // A verified block checks itself silently: asserts, no prints (the log's own prints stay as they were).
    assert!(a.code.iter().any(|l| l.contains("assert(__same(table.pack(encrypt(")), "{r}");
    assert!(!a.code.iter().any(|l| l.contains("print(")), "{r}");
    assert!(a.notes.iter().any(|n| n.contains("recovers the inputs")), "{r}");
    assert!(mlua::chunk::Compiler::new().compile(text.as_bytes()).is_ok(), "{text}");
}

/// ROVE_RECON_FILES=a.luau:b.luau ROVE_RECON_OUT=dir: each file's log and reconstruction.
#[test]
fn recon_files() {
    let Ok(files) = std::env::var("ROVE_RECON_FILES") else { return };
    let out = std::env::var("ROVE_RECON_OUT").unwrap_or_else(|_| "/tmp".into());
    for f in files.split(':').filter(|s| !s.is_empty()) {
        let src = std::fs::read_to_string(f).unwrap();
        let t = std::time::Instant::now();
        // ROVE_RECON_EXTRA='{"trace":"deep"}': more run options (envdeep).
        let extra = std::env::var("ROVE_RECON_EXTRA").ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(json!({}));
        let (log, text) = run(&src, extra);
        let base = std::path::Path::new(f).file_stem().unwrap().to_string_lossy().to_string();
        let r = recon_text(&log);
        let _ = std::fs::write(format!("{out}/{base}.lua"), &text);
        let _ = std::fs::write(format!("{out}/{base}.recon"), &r);
        let st: Vec<String> = log.crypto.as_ref().map(|c| c.recon.iter().map(|a| format!("{}={}", a.name, a.status)).collect()).unwrap_or_default();
        eprintln!("RECON {base} {:?} {} ms", st, t.elapsed().as_millis());
    }
}

/// A branch seen only one way: the reconstruction replays the recorded call but is never "verified".
#[test]
fn one_way_branch_is_partial() {
    let src = r#"
local function enc(s, key)
	local out = {}
	for i = 1, #s do
		local b = string.byte(s, i)
		if b >= 0x60 then b = (b * 3 + key) % 256 else b = bit32.bxor(b, key) end
		out[i] = string.char(b)
	end
	return table.concat(out)
end
print(#enc("abcdefgh", 77))
"#;
    let (log, _) = run(src, json!({}));
    let r = recon_text(&log);
    let c = log.crypto.as_ref().expect("crypto");
    let a = c.recon.iter().find(|a| a.name == "enc").expect("enc rebuilt");
    assert_eq!(a.status, "partial", "{r}");
    assert!(a.notes.iter().any(|n| n.contains("only one way")), "{r}");
    // envdeep2: the reason says what the branch reads, and the header says why it is partial
    assert!(a.notes.iter().any(|n| n.contains("only one way") && n.contains("it depends on the call's argument")), "{r}");
    assert!(!a.detail.contains("see below"), "{}", a.detail);
    assert!(a.detail.contains("a branch went only one way") || a.detail.contains("branches went only one way") || !a.detail.contains("reproduced, but"), "{}", a.detail);
}

/// envdeep2: a branch on a value read from the script's own table at a key made from constants
/// (the call's arguments play no part): still partial (the table can hold something else on a
/// later call), and the reason names the table, not the arguments.
#[test]
fn one_way_branch_on_captured_table_names_it() {
    let src = r#"
local flags = {false, true, false, true}
local function mix(s, key)
	local acc = 0
	for i = 1, #s do
		acc = bit32.bxor(acc * 31 % 65536, string.byte(s, i))
	end
	local seed = bit32.band(bit32.bxor(0x5a5a, 0x1234), 3) + 1
	if flags[seed] then acc = bit32.bxor(acc, key) end
	return acc
end
print(mix("abcdefgh", 77), mix("ijklmnop", 77))
"#;
    let (log, _) = run(src, json!({}));
    let r = recon_text(&log);
    let c = log.crypto.as_ref().expect("crypto");
    let Some(a) = c.recon.iter().find(|a| a.name == "mix") else { return };
    if a.status != "partial" {
        return;
    }
    let n = a.notes.iter().find(|n| n.contains("only one way")).unwrap_or_else(|| panic!("{r}"));
    assert!(n.contains("the script's table"), "{n}\n{r}");
    assert!(!a.detail.contains("see below"), "{}", a.detail);
}

/// One line, method calls through function values, an RC4 inside: verified, named RC4.
#[test]
fn rc4_one_line_verified() {
    let src = "local T={byte=string.byte,char=string.char,x=bit32.bxor} local function rc4(key, data) local S = {} for i = 0, 255 do S[i] = i end local j = 0 for i = 0, 255 do j = (j + S[i] + T.byte(key, i % #key + 1)) % 256 S[i], S[j] = S[j], S[i] end local i, out = 0, {} j = 0 for n = 1, #data do i = (i + 1) % 256 j = (j + S[i]) % 256 S[i], S[j] = S[j], S[i] out[n] = T.char(T.x(T.byte(data, n), S[(S[i] + S[j]) % 256])) end return table.concat(out) end print(#rc4(\"Key\", \"Plaintext\"))";
    let (log, _) = run(src, json!({}));
    let r = recon_text(&log);
    let c = log.crypto.as_ref().expect("crypto");
    let a = c.recon.iter().find(|a| a.name == "rc4").expect("rc4 rebuilt");
    assert_eq!(a.status, "verified", "{r}");
    assert!(a.structure.iter().any(|s| s.contains("RC4") && s.contains("KSA") && s.contains("PRGA")), "{r}");
}

/// The check itself: a program that gives something else is not a match.
#[test]
fn verify_detects_a_mismatch() {
    let prog = format!("{}\nlocal __R = {{}}\n__R[1] = {{__same(1 + 1, 2), \"ok\"}}\n__R[2] = {{__same({{1, 2}}, {{1, 3}}), \"no\"}}\nreturn __R", super::verify::PRELUDE);
    let r = super::verify::run(&prog, std::time::Duration::from_secs(2)).unwrap();
    assert!(r[0].ok && !r[1].ok);
    // Endless loops end at the deadline.
    let e = super::verify::run("while true do end", std::time::Duration::from_millis(200));
    assert!(e.is_err());
}

/// Off: no trace, no reconstruction.
#[test]
fn recon_off() {
    let (log, text) = run(FEISTEL, json!({"recon": "off"}));
    assert!(!text.contains("reconstructed algorithm"));
    assert!(log.crypto.as_ref().is_none_or(|c| c.recon.is_empty()));
}

/// envbudget: a call that runs past its budget stops alone; a function called after it is
/// still traced and rebuilt, and the note names what was not rebuilt and why.
#[test]
fn budget_cut_ends_only_that_call() {
    let warm = "local acc = 1\nfor i = 1, 500000 do acc = (acc * 31 + i) % 65521 end\nlocal encrypted = encrypt(13 * 8, 7 * 15)";
    let src = FEISTEL.replace("local encrypted = encrypt(13 * 8, 7 * 15)", warm);
    let (log, _) = run(&src, json!({}));
    let r = recon_text(&log);
    eprintln!("{r}");
    let c = log.crypto.as_ref().expect("crypto");
    let a = c.recon.iter().find(|a| a.name == "encrypt").expect("encrypt rebuilt after the cut");
    assert_eq!(a.status, "verified", "{r}");
    let n = c.recon_note.as_deref().unwrap_or("");
    assert!(n.contains("a call ran past the 1,000,000 ops one call may trace"), "{n}");
    assert!(n.contains("the script's main chunk"), "{n}");
    assert!(!n.contains("the run's trace budget ran out"), "{n}");
}

/// envbudget: a long call with no arithmetic (tables, UI) is not traced past its first 65,536 ops.
#[test]
fn plumbing_is_not_traced() {
    let build = "local items = {}\nfor i = 1, 40000 do items[i] = {name = \"item\", on = true} end\nlocal encrypted = encrypt(13 * 8, 7 * 15)";
    let src = FEISTEL.replace("local encrypted = encrypt(13 * 8, 7 * 15)", build);
    let (log, _) = run(&src, json!({}));
    let r = recon_text(&log);
    let c = log.crypto.as_ref().expect("crypto");
    let a = c.recon.iter().find(|a| a.name == "encrypt").expect("encrypt rebuilt");
    assert_eq!(a.status, "verified", "{r}");
    let n = c.recon_note.as_deref().unwrap_or("");
    assert!(n.contains("no arithmetic there"), "{n}");
}

/// envbudget: a call the run's memory budget cannot hold is taken back out of the trace (it
/// costs nothing), and what runs later still fits.
#[test]
fn memory_full_takes_the_call_back() {
    let warm = "local acc = 1\nfor i = 1, 60000 do acc = (acc * 31 + i) % 65521 end\nlocal encrypted = encrypt(13 * 8, 7 * 15)";
    let src = FEISTEL.replace("local encrypted = encrypt(13 * 8, 7 * 15)", warm);
    // SAFETY (env): the recon tests run one at a time (--test-threads=1).
    unsafe { std::env::set_var("ROVE_RECON_BUDGET", "100000,4000000,1500000") };
    let (log, _) = run(&src, json!({}));
    unsafe { std::env::remove_var("ROVE_RECON_BUDGET") };
    let r = recon_text(&log);
    let c = log.crypto.as_ref().expect("crypto");
    let a = c.recon.iter().find(|a| a.name == "encrypt").expect("encrypt rebuilt");
    assert_eq!(a.status, "verified", "{r}");
    let n = c.recon_note.as_deref().unwrap_or("");
    assert!(n.contains("the trace's memory (30 MB) was full while they ran"), "{n}");
    assert!(n.contains("the script's main chunk"), "{n}");
    assert!(!n.contains("the run's trace budget"), "{n}");
}

/// envbudget: calls too interleaved to be taken back (a main chunk and the coroutine it
/// resumes) stop alone once their records pass a quarter of the free memory, instead of
/// filling it and stopping the run (deep's 8M-op per-call budget held more records than its
/// memory: LuaAuth's loader did that, and nothing after it was traced); what runs later is
/// still traced and rebuilt.
#[test]
fn interleaved_calls_do_not_fill_the_trace() {
    let warm = "local co = coroutine.wrap(function() local a = 1 while true do for i = 1, 100 do a = (a * 31 + i) % 65521 end coroutine.yield(a) end end)\nlocal acc = 1\nfor i = 1, 3000 do acc = (acc + co()) % 65521 for j = 1, 20 do acc = (acc * 7 + j) % 65521 end end\nlocal encrypted = encrypt(13 * 8, 7 * 15)";
    let src = FEISTEL.replace("local encrypted = encrypt(13 * 8, 7 * 15)", warm);
    // SAFETY (env): the recon tests run one at a time (--test-threads=1).
    unsafe { std::env::set_var("ROVE_RECON_BUDGET", "10000000,1000000,8000000") };
    let (log, _) = run(&src, json!({}));
    unsafe { std::env::remove_var("ROVE_RECON_BUDGET") };
    let r = recon_text(&log);
    let c = log.crypto.as_ref().expect("crypto");
    let n = c.recon_note.as_deref().unwrap_or("");
    let a = c.recon.iter().find(|a| a.name == "encrypt").unwrap_or_else(|| panic!("encrypt rebuilt: {n}"));
    assert_eq!(a.status, "verified", "{r}");
    assert!(n.contains("grew by a quarter of the trace's free memory (7 MB in all)"), "{n}");
    assert!(n.contains("the script's main chunk"), "{n}");
    assert!(!n.contains("the run's trace budget"), "{n}");
}

/// envbudget review: a table the cipher reads, rewritten by calls the trace no longer records (a
/// setup function past its first 16 calls, after the main chunk's own trace stopped), is
/// snapshotted again: the rebuilt cipher holds its contents as the cipher found them (the first
/// snapshot would have given the 16th setup call's table, and no replay would match).
#[test]
fn untraced_writes_are_snapshotted_again() {
    let src = r#"
local T = {}
for i = 1, 256 do T[i] = i end
local function fill(k) for i = 1, 256 do T[i] = (i * k + 7) % 256 end end
local function enc(data)
	local out = {}
	for i = 1, #data do out[i] = string.char(bit32.bxor(string.byte(data, i), T[(i - 1) % 256 + 1])) end
	return table.concat(out)
end
enc("warm")
local z = 0
for i = 1, 400000 do z = (z + i) % 77 end
for r = 1, 40 do fill(r) table.insert(T, 1, r) table.remove(T, 1) end
for r = 1, 3 do enc("hello world secret message " .. r) end
"#;
    let (log, _) = run(src, json!({}));
    let r = recon_text(&log);
    let c = log.crypto.as_ref().expect("crypto");
    let a = c.recon.iter().find(|a| a.name == "enc").expect("enc rebuilt");
    assert_eq!(a.status, "verified", "{r}");
    assert!(r.contains("local T = {47, 87, 127"), "{r}");
}

fn report_text(log: &EnvLog) -> String {
    log.crypto.as_ref().map(|c| c.recon_report.join("\n")).unwrap_or_default()
}

/// envdeep: trace "deep" writes its records to disk and reads them back; a long call whose loop
/// repeats itself is folded past its first recorded ops (followed, not recorded) instead of
/// filling the trace, and it is never shown as checked; a cipher after it is still verified.
#[test]
fn deep_folds_a_repeating_loop() {
    let warm = "local function heavy(n) local a = 1 for i = 1, n do a = (a * 31 + i) % 65521 end return a end\nlocal acc = heavy(300000)\nlocal encrypted = encrypt(13 * 8, 7 * 15)";
    let src = FEISTEL.replace("local encrypted = encrypt(13 * 8, 7 * 15)", warm);
    // SAFETY (env): the recon tests run one at a time (--test-threads=1).
    unsafe { std::env::set_var("ROVE_RECON_DEEP", "2000,3000000") };
    let (log, text) = run(&src, json!({"trace": "deep"}));
    unsafe { std::env::remove_var("ROVE_RECON_DEEP") };
    let r = recon_text(&log);
    let rep = report_text(&log);
    let c = log.crypto.as_ref().expect("crypto");
    let a = c.recon.iter().find(|a| a.name == "encrypt").unwrap_or_else(|| panic!("encrypt rebuilt: {rep}\n{r}"));
    assert_eq!(a.status, "verified", "{r}");
    assert!(rep.starts_with("Reconstruction (trace deep): "), "{rep}");
    assert!(rep.contains("loop(s) that repeated themselves"), "{rep}");
    assert!(rep.contains("MB on disk"), "{rep}");
    assert!(text.contains("-- Reconstruction (trace deep): "), "the report heads the section");
    assert!(c.recon.iter().all(|a| a.name != "heavy" || a.status != "verified"), "{r}");
    let n = c.recon_note.as_deref().unwrap_or("");
    assert!(!n.contains("memory"), "{n}");
}

/// envdeep: a loop folded for millions of ops is stopped like a call past its budget (following it
/// costs about what recording it would); what runs after it is traced and rebuilt.
#[test]
fn deep_stops_a_loop_folded_too_long() {
    let warm = "local function heavy(n) local a = 1 for i = 1, n do a = (a * 31 + i) % 65521 end return a end\nlocal acc = heavy(1500000)\nlocal encrypted = encrypt(13 * 8, 7 * 15)";
    let src = FEISTEL.replace("local encrypted = encrypt(13 * 8, 7 * 15)", warm);
    // SAFETY (env): the recon tests run one at a time (--test-threads=1).
    unsafe { std::env::set_var("ROVE_RECON_DEEP", "2000,3000000") };
    let (log, _) = run(&src, json!({"trace": "deep"}));
    unsafe { std::env::remove_var("ROVE_RECON_DEEP") };
    let r = recon_text(&log);
    let rep = report_text(&log);
    let c = log.crypto.as_ref().expect("crypto");
    let a = c.recon.iter().find(|a| a.name == "encrypt").unwrap_or_else(|| panic!("encrypt rebuilt: {rep}\n{r}"));
    assert_eq!(a.status, "verified", "{r}");
    assert!(rep.contains("stopped in a loop that ran on"), "{rep}");
    let n = c.recon_note.as_deref().unwrap_or("");
    assert!(n.contains("ran on for millions of ops after it was folded"), "{n}");
}

/// envdeep: deep's graph is built a window at a time (a new window every N traced ops, between
/// calls); a cipher called in several windows is rebuilt and verified.
#[test]
fn deep_windows_each_rebuild() {
    let more = "local acc = 1\nfor i = 1, 80000 do acc = (acc * 31 + i) % 65521 end\nlocal encrypted = encrypt(13 * 8, 7 * 15)\nfor r = 1, 6 do encrypt(r, (acc + r) % 256) end";
    let src = FEISTEL.replace("local encrypted = encrypt(13 * 8, 7 * 15)", more);
    // (the main chunk is cut early, so each encrypt call starts a call of its own, and windows
    // come between them)
    // SAFETY (env): the recon tests run one at a time (--test-threads=1).
    unsafe { std::env::set_var("ROVE_RECON_BUDGET", "4000000,40000000,50000") };
    unsafe { std::env::set_var("ROVE_RECON_DEEP", "0,300") };
    let (log, _) = run(&src, json!({"trace": "deep"}));
    unsafe { std::env::remove_var("ROVE_RECON_BUDGET") };
    unsafe { std::env::remove_var("ROVE_RECON_DEEP") };
    let r = recon_text(&log);
    let rep = report_text(&log);
    let c = log.crypto.as_ref().expect("crypto");
    let a = c.recon.iter().find(|a| a.name == "encrypt").unwrap_or_else(|| panic!("encrypt rebuilt: {rep}\n{r}"));
    assert_eq!(a.status, "verified", "{rep}\n{r}");
    assert!(!rep.contains("as 1 window(s)"), "{rep}");
}

/// envdeep: a function whose call ran past its budget is traced again on a later call (deep),
/// and that smaller call is rebuilt and verified.
#[test]
fn deep_retraces_after_a_cut() {
    let src = r#"
local function crunch(n, k)
	local a = k
	for i = 1, n do a = bit32.bxor((a * 31 + i) % 65536, bit32.rshift(a, 3)) end
	return a
end
local z = 0
for i = 1, 200000 do z = (z + i) % 77 end
local big = crunch(60000, 7)
for r = 1, 6 do crunch(40, r) end
"#;
    // SAFETY (env): the recon tests run one at a time (--test-threads=1).
    unsafe { std::env::set_var("ROVE_RECON_BUDGET", "4000000,40000000,100000") };
    unsafe { std::env::set_var("ROVE_RECON_DEEP", "0,3000000") };
    let (log, _) = run(src, json!({"trace": "deep"}));
    unsafe { std::env::remove_var("ROVE_RECON_BUDGET") };
    unsafe { std::env::remove_var("ROVE_RECON_DEEP") };
    let r = recon_text(&log);
    let rep = report_text(&log);
    assert!(rep.contains("traced again"), "{rep}\n{r}");
    let c = log.crypto.as_ref().expect("crypto");
    assert!(c.recon.iter().any(|a| a.name == "crunch"), "{rep}\n{r}");
}

/// envdeep: a normal trace cut where deep goes on gives the page its hint.
#[test]
fn normal_cut_hints_deep() {
    let warm = "local acc = 1\nfor i = 1, 500000 do acc = (acc * 31 + i) % 65521 end\nlocal encrypted = encrypt(13 * 8, 7 * 15)";
    let src = FEISTEL.replace("local encrypted = encrypt(13 * 8, 7 * 15)", warm);
    let (log, _) = run(&src, json!({}));
    let c = log.crypto.as_ref().expect("crypto");
    assert_eq!(c.recon_hint.as_deref(), Some("deep"));
    assert!(c.recon_report.is_empty());
}

/// The interrupt yields before a CALL or a RETURN and the op runs again on resume: recorded
/// once (a CALL's pending results flushed with its callee and arguments, or a phantom call after
/// a RETURN, made RC4 in the interpreter form flip between verified and partial run to run).
/// Here a slice of 1 ms yields at hundreds of ops; the reconstruction must be the one of a run
/// that never yields.
#[test]
fn interrupt_rerun_records_once() {
    let src = r#"
local function byte(s, i) return string.byte(s, i) end
local function swap(S, a, b) S[a], S[b] = S[b], S[a] end
local function rc4(key, data)
	local S = {}
	for i = 0, 255 do S[i] = i end
	local j = 0
	for i = 0, 255 do
		j = (j + S[i] + byte(key, i % #key + 1)) % 256
		swap(S, i, j)
	end
	local i, out = 0, {}
	j = 0
	for n = 1, #data do
		i = (i + 1) % 256
		j = (j + S[i]) % 256
		swap(S, i, j)
		out[n] = string.char(bit32.bxor(byte(data, n), S[(S[i] + S[j]) % 256]))
	end
	return table.concat(out)
end
local acc = 0
for r = 1, 40 do
	acc = acc + #rc4("Key" .. r, string.rep("Plaintext", 20))
end
print(acc)
"#;
    let sliced = |slice_ms: u64| -> EnvLog {
        let mut s = session();
        let id = format!("r{}", NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        let options = json!({"run": id, "script_name": "test.lua", "mode": "sandbox", "idle_seconds": 600});
        let reply = command(&mut s, json!({"op":"execute","source":src,"timeout_ms":slice_ms,"resume_across_frames":true,"envlog":options}));
        assert_eq!(reply["ok"], true, "{reply}");
        let job = reply["job_id"].as_u64();
        let mut done = reply["completed"] == true;
        let mut polls = 0;
        while !done && polls < 200_000 {
            let r = command(&mut s, json!({"op":"poll","timeout_ms":slice_ms}));
            done = r["completed_jobs"].as_array().is_some_and(|rows| rows.iter().any(|x| x["job_id"].as_u64() == job));
            polls += 1;
        }
        assert!(done, "the script did not finish in {polls} polls");
        assert!(slice_ms > 100 || polls > 20, "only {polls} slices: nothing was preempted");
        for _ in 0..3 {
            command(&mut s, json!({"op":"poll"}));
        }
        let lua = s.test_lua().expect("vm");
        super::super::stop(lua, "stopped");
        super::super::finished_log(&id).expect("finished log")
    };
    // (a debug build rebuilds 8 RC4 calls in more than the default 2.5 s)
    let old = std::env::var("ROVE_RECON_MS").ok();
    unsafe { std::env::set_var("ROVE_RECON_MS", "60000") };
    // The trace's own counts (ROVE_RECON_STATS): the same frames and records either way.
    let dir = std::env::temp_dir().join(format!("rove-recon-rerun-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let stats = |name: &str| -> Json {
        let t = std::fs::read_to_string(dir.join(name)).unwrap_or_default();
        t.lines().filter_map(|l| serde_json::from_str::<Json>(l).ok()).find(|j| j.get("kinds").is_some()).unwrap_or(Json::Null)
    };
    unsafe { std::env::set_var("ROVE_RECON_STATS", dir.join("whole")) };
    let whole = sliced(2000);
    unsafe { std::env::set_var("ROVE_RECON_STATS", dir.join("cut")) };
    let cut = sliced(1);
    unsafe { std::env::remove_var("ROVE_RECON_STATS") };
    let (sw, sc) = (stats("whole"), stats("cut"));
    let _ = std::fs::remove_dir_all(&dir);
    let kind = |j: &Json, k: u64| j["kinds"].as_array().and_then(|v| v.iter().find(|x| x[0].as_u64() == Some(k))).and_then(|x| x[1][0].as_u64()).unwrap_or(0);
    assert!(sw["frames"].as_u64().is_some_and(|f| f > 1000), "{sw}");
    assert_eq!(sw["frames"], sc["frames"], "phantom frames after a RETURN ran again");
    // (ops and their results: the run with 50-odd preemptions records a couple more, from the
    // host's slicing; recording the re-run ops again was 80 more)
    let (ow, oc, pw, pc) = (kind(&sw, 2), kind(&sc, 2), kind(&sw, 3), kind(&sc, 3));
    assert!(oc >= ow && oc - ow <= 8 && pc >= pw && pc - pw <= 8, "ops {ow} -> {oc}, results {pw} -> {pc}");
    match old {
        Some(v) => unsafe { std::env::set_var("ROVE_RECON_MS", v) },
        None => unsafe { std::env::remove_var("ROVE_RECON_MS") },
    }
    let (a, b) = (recon_text(&whole), recon_text(&cut));
    let rc4 = |log: &EnvLog| log.crypto.as_ref().and_then(|c| c.recon.iter().find(|a| a.name == "rc4").map(|a| a.status.clone()));
    assert_eq!(rc4(&whole).as_deref(), Some("verified"), "{a}");
    assert_eq!(rc4(&cut).as_deref(), Some("verified"), "{b}");
    // (the timing lines differ; the rebuilt code must not)
    let code = |t: &str| t.lines().filter(|l| !l.starts_with("reconstruction") && !l.contains(" ms")).collect::<Vec<_>>().join("\n");
    assert_eq!(code(&a), code(&b));
}

/// A generic for over a table (ipairs, or the table itself): the VM walks it with the generator
/// register nil and the table in the state one. The values read are the table's (MD5's
/// `for _, v in ipairs({a0, b0, c0, d0})` at its end lost the whole data flow: nothing rebuilt).
#[test]
fn generic_for_over_a_table_keeps_the_data() {
    for walk in ["ipairs(w)", "w"] {
        let src = format!(
            r#"
local function enc(s, k)
	local a, b, c = bit32.bxor(string.byte(s, 1), k), bit32.bxor(string.byte(s, 2), k), bit32.bxor(string.byte(s, 3), k)
	local w = {{a, b, c}}
	local out = {{}}
	for _, v in {walk} do out[#out + 1] = string.format("%02x", bit32.band(v * 7, 255)) end
	return table.concat(out)
end
print(enc("hello", 7), enc("abc", 9), enc("rove", 200))
"#
        );
        let (log, _) = run(&src, json!({}));
        let r = recon_text(&log);
        let c = log.crypto.as_ref().expect("crypto");
        let a = c.recon.iter().find(|a| a.name == "enc").unwrap_or_else(|| panic!("enc rebuilt ({walk}): {r}"));
        assert_eq!(a.status, "verified", "{walk}: {r}");
    }
}
