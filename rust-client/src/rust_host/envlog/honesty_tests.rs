//! envteam2 G4: the log says what happened (grader findings #13 #14 #17 #23 #26 #32): a thread
//! the script closed or cancelled is not "still waiting", a coroutine's error is not "uncaught",
//! a statement call's results are "not used" (not "nothing"), a remote's payload keeps its deep
//! tables, an instance's path is the one at the time, a request that got no answer says so, and
//! the reconstruction fits in what is left of the run's time.
use crate::envlog::model::*;
use crate::rust_host::session::Session;
use serde_json::{json, Value as Json};

fn command(session: &mut Session, request: Json) -> Json {
    serde_json::from_slice(&session.request(&serde_json::to_vec(&request).unwrap()).unwrap()).unwrap()
}

fn session() -> Session {
    let mut session = Session::new();
    command(&mut session, json!({"op":"init","memory_mb":64,"snapshot":{
        "version":1,"sequence":0,"offline_sandbox":true,"initial_replication_complete":true,"nodes":[
            {"id":"game","class_name":"DataModel","name":"game"},
            {"id":"ws","class_name":"Workspace","name":"Workspace","parent":"game"},
            {"id":"rs","class_name":"ReplicatedStorage","name":"ReplicatedStorage","parent":"game"},
            {"id":"remote","class_name":"RemoteEvent","name":"Buy","parent":"rs"},
            {"id":"players","class_name":"Players","name":"Players","parent":"game"}
        ]}}));
    session
}

static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

/// Runs `source` logged (polls `frames` times, `sleep_ms` apart), stops, and returns the log and its .lua.
fn run(source: &str, extra: Json, frames: usize, sleep_ms: u64) -> (EnvLog, String) {
    let mut s = session();
    let id = format!("g4t{}", NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    let mut options = json!({"run": id, "script_name": "test.lua", "mode": "sandbox", "idle_seconds": 600});
    if let (Json::Object(o), Json::Object(e)) = (&mut options, extra) {
        o.extend(e);
    }
    let reply = command(&mut s, json!({"op":"execute","source":source,"timeout_ms":2000,"resume_across_frames":true,"envlog":options}));
    assert_eq!(reply["ok"], true, "{reply}");
    for _ in 0..frames {
        if sleep_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(sleep_ms));
        }
        command(&mut s, json!({"op":"poll"}));
    }
    let lua = s.test_lua().expect("vm");
    super::stop(lua, "stopped");
    let log = super::finished_log(&id).expect("finished log");
    let text = crate::envlog::render(&log, &crate::envlog::LuaOptions::default()).text;
    (log, text)
}

fn dump(log: &EnvLog) -> String {
    serde_json::to_string_pretty(&log.events).unwrap()
}

/// #13: coroutine.close / task.cancel end the thread (its waiting call "never returned", the
/// thread "was cancelled"); an error a coroutine hands back to coroutine.resume or to the wrap's
/// caller is not uncaught; an error in a task.spawn thread is.
#[test]
fn closed_threads_never_return_and_coroutine_errors_are_not_uncaught() {
    let src = "local co2 = coroutine.create(function() coroutine.yield() end)\n\
        coroutine.resume(co2)\n\
        coroutine.close(co2)\n\
        local t = task.spawn(function() task.wait(10) end)\n\
        task.cancel(t)\n\
        pcall(function() local x = coroutine.wrap(function() error('wrapped') end) x() end)\n\
        local co = coroutine.create(function() error('co-boom') end)\n\
        coroutine.resume(co)\n\
        task.spawn(function() error('real uncaught') end)\n\
        print('done')\n";
    let (log, lua) = run(src, json!({}), 4, 10);
    assert!(!lua.contains("still waiting when the log ended"), "{lua}");
    assert!(lua.contains("never returned: coroutine.close at L3 closed its thread"), "{lua}");
    assert!(lua.contains("never returned: task.cancel at L5 closed its thread"), "{lua}");
    let err = |needle: &str| {
        log.events.iter().find_map(|e| match &e.kind {
            EventKind::Error { message, uncaught, .. } if message.contains(needle) => Some(*uncaught),
            _ => None,
        })
    };
    assert_eq!(err("wrapped"), Some(false), "{}", dump(&log));
    assert_eq!(err("co-boom"), Some(false), "{}", dump(&log));
    assert_eq!(err("real uncaught"), Some(true), "{}", dump(&log));
    assert!(lua.contains("coroutine.resume returned it"), "{lua}");
    assert!(lua.contains("raised in the caller of the wrapped function"), "{lua}");
    assert!(lua.contains("!! error (uncaught, thread"), "{lua}");
    let killed = log.threads.iter().filter(|t| matches!(t.ended, Some(ThreadResult::Killed))).count();
    assert_eq!(killed, 2, "{:?}", log.threads);
}

/// #14: a statement call's results were dropped before the trace could read them: "not used",
/// not "nothing"; more than three results show; a returned closure shows where it was defined.
#[test]
fn unused_results_are_not_nothing_and_all_results_show() {
    let src = "local function counter()\n\
        local n = 0\n\
        return function(step) n = n + (step or 1) return n end\n\
        end\n\
        local c1 = counter()\n\
        c1(5)\n\
        local function va(...) return ... end\n\
        print(va(1, 2, 3, 4, 5, 6, 7, 8, 9, 10))\n\
        print(c1())\n";
    let (log, lua) = run(src, json!({}), 3, 0);
    let c = log.crypto.as_deref().expect("crypto report");
    let f = c.functions.join("\n");
    assert!(f.contains("(5) --> (results not used, not recorded)"), "{f}");
    assert!(f.contains("--> 1, 2, 3, 4, 5, 6, 7, 8, … 2 more"), "{f}");
    assert!(f.contains("--> function (line 3)"), "{f}");
    assert!(!f.contains("line -1"), "{f}");
    assert!(lua.contains("function_L3(5) -- L6 script function (line 3) (results not used)"), "{lua}");
}

/// #17: a remote's arguments keep tables deeper than the usual 3 levels.
#[test]
fn remote_arguments_keep_deep_tables() {
    let src = "local re = Instance.new('RemoteEvent') re.Name = 'Buy' re.Parent = workspace\n\
        re:FireServer({nested = {deep = {1, 2, {3, {4, {5}}}}}})\n\
        print({a = {b = {c = {d = 1}}}})\n";
    let (log, lua) = run(src, json!({}), 3, 0);
    fn depth(v: &Value) -> usize {
        match v {
            Value::Table { array, hash, depth_cut, .. } if !depth_cut => 1 + array.iter().chain(hash.iter().map(|(_, v)| v)).map(depth).max().unwrap_or(0),
            _ => 0,
        }
    }
    let remote = log.events.iter().find_map(|e| match &e.kind {
        EventKind::Call { callee: Callee::Method { method, .. }, args, .. } if method == "FireServer" => args.first().cloned(),
        _ => None,
    });
    let remote = remote.unwrap_or_else(|| panic!("no FireServer: {}", dump(&log)));
    assert_eq!(depth(&remote), 6, "{remote:?}");
    assert!(lua.contains("{5}"), "{lua}");
    // Other calls keep the usual depth.
    let printed = log.events.iter().find_map(|e| match &e.kind {
        EventKind::Call { callee: Callee::Builtin { name }, args, .. } if name == "print" => args.first().cloned(),
        _ => None,
    });
    assert_eq!(printed.as_ref().map(depth), Some(3), "{printed:?}");
}

/// #23: an instance's path in an event is where it was then, not after a later Destroy or
/// rename in the same frame.
#[test]
fn instance_paths_are_the_paths_at_the_time() {
    let src = "local f = Instance.new('Folder')\n\
        f.Name = 'QAFolder'\n\
        f.Parent = workspace\n\
        local p = Instance.new('Part', f)\n\
        p.Name = 'P1'\n\
        p:GetFullName()\n\
        f:Destroy()\n\
        print('after')\n";
    let (log, _lua) = run(src, json!({}), 3, 0);
    let names = |v: &Value| match v {
        Value::Instance { path, in_datamodel, .. } => Some((path.iter().map(|s| s.name.as_str()).collect::<Vec<_>>().join("."), *in_datamodel)),
        _ => None,
    };
    let get_full = log.events.iter().find_map(|e| match &e.kind {
        EventKind::Call { callee: Callee::Method { method, .. }, self_: Some(me), .. } if method == "GetFullName" => names(me),
        _ => None,
    });
    assert_eq!(get_full, Some(("Workspace.QAFolder.P1".to_owned(), true)), "{}", dump(&log));
    let destroyed = log.events.iter().find_map(|e| match &e.kind {
        EventKind::Call { callee: Callee::Method { method, .. }, self_: Some(me), .. } if method == "Destroy" => names(me),
        _ => None,
    });
    assert_eq!(destroyed, Some(("Workspace.QAFolder".to_owned(), true)), "{}", dump(&log));
    // Before the rename it was still "Part".
    let made = log.events.iter().find_map(|e| match &e.kind {
        EventKind::Call { ret: Some(r), args, .. } if args.len() == 2 && matches!(r.first(), Some(Value::Instance { class, .. }) if class == "Part") => r.first().and_then(names),
        _ => None,
    });
    assert_eq!(made, Some(("Workspace.QAFolder.Part".to_owned(), true)), "{}", dump(&log));
}

/// #26: a real request that got no answer says so (no "reply 0 B"); one the sandbox's
/// public-only guard refused says it was never sent.
#[test]
fn requests_without_an_answer_say_so() {
    let refused = json!({"error": "http://127.0.0.1:8080/: Dns Failed: resolve dns name '127.0.0.1:8080': env log sandbox: local and private addresses can't be reached", "HttpError": "DnsResolve"});
    assert_eq!(super::http_failure(&refused), Some((true, "HttpError: DnsResolve".to_owned())));
    let failed = json!({"error": "http://x.invalid/: Connection Failed: Connect error", "HttpError": "ConnectFail"});
    assert_eq!(super::http_failure(&failed), Some((false, "HttpError: ConnectFail".to_owned())));
    assert_eq!(super::http_failure(&json!({"StatusCode": 200, "BodyBase64": ""})), None);
    // End to end (tests skip the public-only guard): a port nobody listens on.
    let (log, lua) = run(
        "pcall(function() return game:HttpGet('http://127.0.0.1:9/x') end) print('after')",
        json!({"allow_network": true}),
        40,
        20,
    );
    let line = lua.lines().find(|l| l.contains("http://127.0.0.1:9/x") && l.contains("GET")).unwrap_or_else(|| panic!("{lua}\n{}", dump(&log)));
    assert!(line.contains("no answer (HttpError:"), "{line}");
    assert!(!line.contains("reply 0 B"), "{line}");
}

/// #32: the reconstruction's deadline fits in what is left of the run's time limit (at least
/// 300 ms), and says when that made it shorter.
#[test]
fn reconstruction_fits_in_the_run_time_left() {
    use std::time::Duration;
    if std::env::var_os("ROVE_RECON_MS").is_some() {
        return;
    }
    assert!(!super::recon::set_deadline(1, Duration::from_secs(60)), "a minute left: the usual 2.5 s");
    assert!(super::recon::set_deadline(1, Duration::ZERO), "nothing left: squeezed");
    assert!(!super::recon::over(), "at least 300 ms");
    std::thread::sleep(Duration::from_millis(400));
    assert!(super::recon::over(), "300 ms, not 2.5 s");
    assert!(super::recon::set_deadline(8, Duration::from_secs(5)), "deep (20 s) within 5 s left");
}

/// #31: a run without the data trace records no reconstruction trace (it is reported only in the
/// crypto section, which such a run does not have); with the data trace it does.
#[test]
fn no_data_trace_no_reconstruction_trace() {
    unsafe extern "C" {
        static rove_envrecon_on: bool;
    }
    let on = || unsafe { std::ptr::read_volatile(&raw const rove_envrecon_on) };
    for (trace, want) in [("off", false), ("normal", true)] {
        let mut s = session();
        let id = format!("g4r{}", NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        let src = "local x = 0 for i = 1, 100 do x = bit32.bxor(x, i) end print(x)";
        let reply = command(&mut s, json!({"op":"execute","source":src,"timeout_ms":2000,"resume_across_frames":true,
            "envlog":{"run": id, "script_name": "test.lua", "mode": "sandbox", "idle_seconds": 600, "trace": trace}}));
        assert_eq!(reply["ok"], true, "{reply}");
        command(&mut s, json!({"op":"poll"}));
        assert_eq!(on(), want, "trace {trace}");
        let lua = s.test_lua().expect("vm");
        super::stop(lua, "stopped");
        let log = super::finished_log(&id).expect("finished log");
        assert_eq!(log.crypto.is_some(), want, "trace {trace}");
        assert!(!on(), "the run's end stops it");
    }
}
