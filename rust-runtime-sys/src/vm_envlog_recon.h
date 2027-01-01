// Rove env logger, reconstruction trace (envrecon): every op of the script's
// own code, with the values it read and wrote, so the Rust side
// (rust-client rust_host/envlog/recon) can rebuild what the script computed
// as expressions linked by the op that produced each value (not by equal
// numbers), and emit a runnable reconstruction of an algorithm it ran.
//
// Included by vm_envlog.cpp. The interpreter's single-step dispatch calls
// rove_envlog_recon_op before every op of a thread in the run's set running
// the script's code while rove_envrecon_on is set (lvmexecute.cpp). Like the
// rest of the logger the hook only copies: no Lua allocation, no metamethod,
// no error, no yield, no register / top / savedpc written. Values are written
// raw; strings are interned by address (freed ones are forgotten through
// rove_envlog_freeobj), tables snapshotted once when first used as a table.
//
// Stream: u64 words. A record is a header word (kind in the low byte, a count
// in the next byte) then its words; a value is two words (tt | sub << 8 |
// extra << 32, bits). Kinds (mirrored in rust_host/envlog/recon/stream.rs):
//   ENTER  w0: 1 | nv<<8 | pc<<32; w1: serial | parent<<32; w2: closure;
//          w3: proto id | tid<<32; w4: base address; w5: depth | nargs<<32; nv values (the arguments)
//   OP     w0: 2 | nv<<8 | op<<16 | pc<<32; w1: serial | extra<<32 (FASTCALL*: the CALL's A); w2: insn | aux<<32; nv values (what it reads)
//   POST   w0: 3 | nv<<8 | pc<<32; w1: serial; nv values (what the op at pc wrote)
//   STR    w0: 4 | id<<32; w1: len | stored<<32; ceil(stored/8) words
//   FN     w0: 5 | isC<<8 | proto id<<32; w1: closure; w2: C function
//   SNAP   w0: 6 | n<<32; w1: table; w2: metatable; n key/value pairs (4 words each)
//   FREE   w0: 7 | isstr<<8 | id<<32; w1: address
//   PROTO  (at the drain) w0: 8 | id<<32; w1: linedefined | numparams<<32 | vararg<<40 | nups<<48;
//          w2: sizecode | nlocvars<<32; w3: name str id | source str id<<32;
//          ceil(sizecode/2) words of lines (u32 each); nlocvars words (name id | reg<<32 | ...) + 1 word (startpc | endpc<<32) each;
//          nups words (name str id)
//   MOVEUV w0: 9; w1: old address; w2: new address (an upvalue closed)
//   CUT    w0: 10 | why<<8 (a budget ran out: nothing after it)
//   UNWIND w0: 11; w1: serial (a frame left without its RETURN: an error)
//   REBASE w0: 12; w1: serial; w2: new base address (PREPVARARGS moved the frame)
//   RESTACK w0: 13; w1: old stack; w2: new stack; w3: size in bytes (a thread's stack moved)
//   LSKIP  w0: 15 | pc<<32; w1: serial | iterations<<32 (envdeep: the frame's loop at pc repeats
//          itself; its ops are not recorded from here)
//   LRESUME w0: 16 | nlocs<<8 | overflow<<16; w1: serial; w2: ops skipped; w3: iterations skipped;
//          nlocs words: upvalue locations written while skipped (overflow: more than that). The
//          frame's registers are unknown again; tables written meanwhile are snapshotted again.
//   WINDOW w0: 17 (envdeep: a new window; objects and snapshots are described again after it,
//          so a window is read as a graph of its own)
//   RCUT   w0: 14 | why<<8 | rolled<<16; w1: root serial; w2: ops; w3: root proto id (one region
//          stopped, the run goes on; why 1: its op budget, 2: plumbing, no arithmetic, 3: the run's
//          budgets (memory) would not hold it). rolled: its
//          records were taken back out of the stream (nothing of it is left: it costs no memory),
//          else its frames were UNWOUND just before
//
// Regions (envbudget): a frame is traced when its caller is (one region: an
// invocation and everything it calls), else it starts a region of its own if
// its closure has started fewer than K_CLOSURE and its proto fewer than
// K_PROTO (a closure's first always). A region that uses up its own op budget,
// or shows no arithmetic in its first PLUMB_OPS ops, stops alone (RCUT); new
// calls start new regions. A region stopped while the newest one, with no other
// region's records after its start, is rolled back: its records leave the stream
// (what it interned, described or snapshotted is forgotten again; the moves and
// frees that happened meanwhile are kept), so a cut costs the run's budgets
// nothing. A region that cannot be taken back stops alone once the stream has grown,
// since it started, by a quarter of what was free then (4; the growth counts other
// regions' records too: a long-open region is stopped before those fill the run).
// The run-wide budgets (traced ops, words) still stop everything (CUT):
// they bound the memory; a region that would overflow them is cut (rolled back)
// instead while it can be, and the run stops only when nearly full. A function
// whose region was cut starts no more regions.

extern "C" bool rove_envrecon_on = false; // some run records (lvmexecute.cpp checks it)
static int rove_envrecon_runs = 0;

enum
{
    RK_ENTER = 1,
    RK_OP = 2,
    RK_POST = 3,
    RK_STR = 4,
    RK_FN = 5,
    RK_SNAP = 6,
    RK_FREE = 7,
    RK_PROTO = 8,
    RK_MOVEUV = 9,
    RK_CUT = 10,
    RK_UNWIND = 11,
    RK_REBASE = 12,
    RK_RESTACK = 13,
    RK_RCUT = 14,
    RK_LSKIP = 15,
    RK_LRESUME = 16,
    RK_WINDOW = 17,
};

static const uint32_t K_CLOSURE = 16;
static const uint32_t K_PROTO = 64;
static const uint64_t PLUMB_OPS = 1 << 16;

struct ReconRegion
{
    uint32_t root;
    uint32_t proto; // the root's proto id
    Closure* cl;    // the root's closure
    bool alive;
    uint64_t ops;
    uint64_t arith; // arithmetic / bit / byte ops seen (the plumbing test)
    size_t w0;      // the stream's size when it started (its records bound: half the run's)
    uint64_t folded = 0; // envdeep: ops its loops ran folded (followed, not recorded)
};

enum
{
    RP_NONE = 0,
    RP_REGS = 1,   // POST of registers [ra, ra + n) (n < 0: to L->top)
    RP_FAST = 2,   // a fast call: POST unless the next op is its fallback
    RP_REBASE = 3, // PREPVARARGS ran: the next op has the new base
};

struct ReconFrame
{
    int depth;
    Closure* cl;
    StkId base; // to tell a new frame at the same depth (compared by offset)
    ptrdiff_t boff;
    uint32_t serial;
    uint32_t pend_pc;
    int pend_ra;
    int pend_n;
    uint8_t pend;
    uint32_t fast_call; // RP_FAST: the CALL's pc
    bool traced;
    uint32_t region;
    // envdeep loop skip: the frame's running op hash (from its region's skip_after on), and
    // while a loop is skipped, its pc range, what it skipped and the upvalues it wrote.
    bool skip;
    bool quiet; // under a skipped loop: nothing below starts a region
    uint8_t sk_nloc;
    bool sk_over;
    uint32_t sk_lo, sk_hi, sk_target;
    uint64_t h;
    uint64_t sk_ops;
    uint32_t sk_iters;
    uint64_t sk_loc[8];
};

// envdeep: a loop of a traced frame (key: serial << 32 | its back-edge target).
struct ReconLoop
{
    uint64_t h_at = 0;
    uint32_t iters = 0;
    uint32_t stale = 0;
    bool full = false;
    std::unordered_set<uint64_t> seen;
};

// envdeep: a closure whose region was cut is traced again at its 2nd, 4th, 8th, 16th later call.
struct ReconRetry
{
    uint32_t cuts = 0;
    uint32_t wait = 0;
    uint32_t seen = 0;
};

// envdeep2: the handoff passes the chunk's buffer itself (malloc'd; the Rust side frees it) and
// gets an empty one back (malloc'd, capacity in *new_cap; null: none, the next append grows).
typedef uint64_t* (*ReconSpillFn)(void* ctx, uint64_t* w, size_t n, size_t cap, size_t* new_cap);

// envdeep2: the stream's words (and a record's values) in a buffer whose append is inlined
// (std::vector's push_back was an out-of-line call per word, 65 call sites in the hook). The same
// operations the trace uses; `insert` only appends.
struct ReconWords
{
    uint64_t* p = nullptr;
    size_t n = 0, cap = 0;
    ReconWords() = default;
    ReconWords(const ReconWords&) = delete;
    ReconWords& operator=(const ReconWords&) = delete;
    ~ReconWords()
    {
        free(p);
    }
    void grow(size_t need)
    {
        size_t c = cap ? cap * 2 : 256;
        while (c < need)
            c *= 2;
        uint64_t* q = (uint64_t*)realloc(p, c * sizeof(uint64_t));
        if (!q)
            abort();
        p = q;
        cap = c;
    }
    __attribute__((always_inline)) inline void push_back(uint64_t v)
    {
        if (LUAU_UNLIKELY(n == cap))
            grow(n + 1);
        p[n++] = v;
    }
    void reserve(size_t c)
    {
        if (c > cap)
        {
            uint64_t* q = (uint64_t*)realloc(p, c * sizeof(uint64_t));
            if (!q)
                abort();
            p = q;
            cap = c;
        }
    }
    void release()
    {
        free(p);
        p = nullptr;
        n = cap = 0;
    }
    size_t size() const
    {
        return n;
    }
    bool empty() const
    {
        return n == 0;
    }
    void clear()
    {
        n = 0;
    }
    uint64_t* data()
    {
        return p;
    }
    uint64_t* begin()
    {
        return p;
    }
    uint64_t* end()
    {
        return p + n;
    }
    uint64_t& operator[](size_t i)
    {
        return p[i];
    }
    void resize(size_t m, uint64_t fill = 0)
    {
        if (m > cap)
            grow(m);
        for (size_t i = n; i < m; i++)
            p[i] = fill;
        n = m;
    }
    template<typename It>
    void insert(uint64_t* /* end() */, It a, It b)
    {
        size_t k = size_t(b - a);
        if (n + k > cap)
            grow(n + k);
        for (size_t i = 0; i < k; i++)
            p[n + i] = a[i];
        n += k;
    }
};

// envdeep2: a set of object addresses, open addressing (the std::unordered_set it replaces
// allocated a node per object and was the hook's biggest cost after the record itself). The same
// operations the trace uses: insert (.second: new), erase, count, clear, empty.
struct ReconPtrSet
{
    struct Ins
    {
        bool second;
    };
    std::vector<uintptr_t> slot; // 0 empty, 1 erased, else an address
    size_t used = 0;             // addresses
    size_t dead = 0;             // erased slots
    static inline size_t hash(uintptr_t k)
    {
        uint64_t x = uint64_t(k) >> 3;
        x *= 0x9E3779B97F4A7C15ull;
        return size_t(x ^ (x >> 29));
    }
    void grow()
    {
        std::vector<uintptr_t> old;
        old.swap(slot);
        size_t cap = 64;
        while (cap < (used + 1) * 2)
            cap <<= 1;
        slot.assign(cap, 0);
        dead = 0;
        size_t m = cap - 1;
        for (uintptr_t k : old)
            if (k > 1)
            {
                size_t i = hash(k) & m;
                while (slot[i])
                    i = (i + 1) & m;
                slot[i] = k;
            }
    }
    Ins insert(const void* p)
    {
        uintptr_t k = uintptr_t(p);
        if ((used + dead + 1) * 10 >= slot.size() * 7)
            grow();
        size_t m = slot.size() - 1, i = hash(k) & m, tomb = SIZE_MAX;
        for (;;)
        {
            uintptr_t v = slot[i];
            if (v == k)
                return {false};
            if (v == 0)
                break;
            if (v == 1 && tomb == SIZE_MAX)
                tomb = i;
            i = (i + 1) & m;
        }
        if (tomb != SIZE_MAX)
        {
            i = tomb;
            dead--;
        }
        slot[i] = k;
        used++;
        return {true};
    }
    size_t find(uintptr_t k) const
    {
        if (!used)
            return SIZE_MAX;
        size_t m = slot.size() - 1, i = hash(k) & m;
        for (;;)
        {
            uintptr_t v = slot[i];
            if (v == k)
                return i;
            if (v == 0)
                return SIZE_MAX;
            i = (i + 1) & m;
        }
    }
    size_t count(const void* p) const
    {
        return find(uintptr_t(p)) != SIZE_MAX ? 1 : 0;
    }
    size_t erase(const void* p)
    {
        size_t i = find(uintptr_t(p));
        if (i == SIZE_MAX)
            return 0;
        slot[i] = 1;
        used--;
        dead++;
        return 1;
    }
    bool empty() const
    {
        return used == 0;
    }
    void clear()
    {
        if (used || dead)
        {
            // (a big table after a window: start small again)
            if (slot.size() > 4096)
                std::vector<uintptr_t>().swap(slot);
            else
                std::fill(slot.begin(), slot.end(), 0);
        }
        used = dead = 0;
    }
};

struct ReconThread
{
    uint32_t tid;
    TValue* stack;
    int stacksize;
    std::vector<ReconFrame> fr;
    // The host preempted the thread in the interrupt before an op (VM_INTERRUPT: CALL, RETURN,
    // a loop's back edge): the resume runs that op again. It was recorded before the yield.
    bool rerun = false;
    int rerun_depth = 0;
    uint32_t rerun_pc = 0;
    Closure* rerun_cl = nullptr;
};

struct RoveRecon
{
    bool on = false;
    bool cut = false;
    uint64_t ops = 0;     // ops seen
    uint64_t traced = 0;  // ops recorded
    uint64_t max_ops = 0; // of traced
    uint64_t region_ops = 0;
    size_t max_words = 0;
    uint64_t max_snap = 0;
    uint64_t snap_used = 0;
    size_t max_str = 0;
    size_t str_used = 0;
    uint32_t next_serial = 1;
    uint32_t next_tid = 1;
    uint32_t th_rerun = 0; // threads with ReconThread::rerun set
    uint32_t next_str = 1;
    ReconWords w;
    ReconWords sc;  // values of the record being built
    ReconWords ssc; // values of a snapshot being built
    std::unordered_map<lua_State*, ReconThread> th;
    lua_State* lastL = nullptr;
    ReconThread* lastT = nullptr;
    std::unordered_map<const TString*, uint32_t> strs;
    std::unordered_map<const Proto*, uint32_t> protos;
    std::vector<Proto*> plist;
    size_t protos_done = 0; // of plist, described in the stream (spilled: when first seen)
    ReconPtrSet objs;    // functions described, tables / buffers given out
    ReconPtrSet snapped; // tables snapshotted (or made in the trace)
    std::vector<ReconRegion> regions;
    std::unordered_map<const void*, uint32_t> starts; // closure / proto -> invocations that could start a region
    uint32_t rcut = 0;
    // Rollback of the newest region (mark_region): where its records start, and what
    // it added since (undone on a rollback), and the records to keep (moves, frees).
    uint32_t mark_region = UINT32_MAX;
    bool mark_ok = false;
    size_t mark = 0;
    std::vector<const TString*> u_strs;
    std::vector<const void*> u_objs;
    std::vector<const void*> u_snapped;
    size_t u_strbytes = 0;
    uint64_t u_snapn = 0;
    std::vector<uint64_t> replay;
    // Tables snapshotted before the mark that the marked region may have written (a
    // rollback takes those writes out: they are snapshotted again when next read);
    // past the cap, a rollback forgets every snapshot.
    std::vector<const void*> u_written;
    bool u_written_all = false;
    // envdeep (trace "deep"; all zero keeps the classic in-memory stream). Spill: full chunks of
    // the stream go to the Rust side (written to disk there), so the stream in memory is one
    // chunk; a region taken back stays in the stream and its RCUT (rolled) tells the reader to
    // drop it (rolled_words: those words, not counted against the budget).
    ReconSpillFn spill = nullptr;
    void* spill_ctx = nullptr;
    size_t spilled = 0;
    size_t chunk_words = 0;
    size_t rolled_words = 0;
    bool retrace = false;
    uint64_t skip_after = 0; // a region's recorded ops after which its repeating loops are skipped
    uint64_t window_ops = 0;
    uint64_t next_window = 0;
    uint64_t skipped = 0; // ops run in skipped loops
    uint32_t skips = 0;
    uint32_t retraced = 0;
    uint32_t windows = 0;
    std::unordered_map<uint64_t, ReconLoop> loops;
    std::unordered_map<const void*, ReconRetry> retry;
    std::unordered_map<const void*, uint32_t> pcuts;
};

// The stream's logical size (what was handed over plus what is in memory), and what counts
// against the budgets (less the regions taken back in place).
static inline size_t recon_wlen(const RoveRecon* R)
{
    return R->spilled + R->w.size();
}
static inline size_t recon_live(const RoveRecon* R)
{
    size_t n = recon_wlen(R);
    return n > R->rolled_words ? n - R->rolled_words : 0;
}

static void recon_handoff(RoveRecon* R)
{
    if (!R->spill || R->w.empty())
        return;
    size_t nc = 0;
    uint64_t* q = R->spill(R->spill_ctx, R->w.p, R->w.n, R->w.cap, &nc);
    R->spilled += R->w.n;
    R->w.p = q;
    R->w.cap = q ? nc : 0;
    R->w.n = 0;
}

static const size_t U_WRITTEN_CAP = 1 << 16;

// The last n words are not the marked region's (a move, a free, another region's
// end): a rollback of it keeps them.
static inline void recon_keep(RoveRecon* R, size_t n)
{
    if (R->mark_ok && !R->spill)
        R->replay.insert(R->replay.end(), R->w.end() - n, R->w.end());
}

static inline void recon_obj_added(RoveRecon* R, const void* o)
{
    if (R->mark_ok)
        R->u_objs.push_back(o);
}

static void recon_stop(RoveRecon* R, int why)
{
    if (!R->on)
        return;
    R->on = false;
    R->cut = why != 0;
    if (why)
        R->w.push_back(RK_CUT | (uint64_t(why) << 8));
    R->strs.clear();
    R->objs.clear();
    R->snapped.clear();
    R->starts.clear();
    R->th.clear();
    R->th_rerun = 0;
    R->lastL = nullptr;
    R->lastT = nullptr;
    if (--rove_envrecon_runs <= 0)
    {
        rove_envrecon_runs = 0;
        rove_envrecon_on = false;
    }
}

static uint32_t recon_str(RoveRecon* R, TString* ts)
{
    auto it = R->strs.find(ts);
    if (it != R->strs.end())
        return it->second;
    uint32_t id = R->next_str++;
    R->strs.emplace(ts, id);
    size_t len = ts->len;
    size_t stored = len <= 65536 && R->str_used + len <= R->max_str ? len : 0;
    R->str_used += stored;
    if (R->mark_ok)
    {
        R->u_strs.push_back(ts);
        R->u_strbytes += stored;
    }
    R->w.push_back(RK_STR | (uint64_t(id) << 32));
    R->w.push_back(uint64_t(len) | (uint64_t(stored) << 32));
    size_t nw = (stored + 7) / 8;
    size_t at = R->w.size();
    R->w.resize(at + nw, 0);
    if (stored)
        memcpy(&R->w[at], getstr(ts), stored);
    return id;
}

static void recon_emit_proto(RoveRecon* R, Proto* p, uint32_t id, bool names_whole);

static uint32_t recon_proto(RoveRecon* R, Proto* p)
{
    auto it = R->protos.find(p);
    if (it != R->protos.end())
        return it->second;
    uint32_t id = uint32_t(R->plist.size() + 1);
    R->protos.emplace(p, id);
    R->plist.push_back(p);
    // envdeep2: a spilled stream describes a proto when it is first seen (the reader rebuilds
    // windows while the script runs, before rove_envlog_recon_take). A PROTO record has no frame
    // serial, so a region taken back keeps it.
    if (R->spill)
    {
        recon_emit_proto(R, p, id, true);
        R->protos_done = R->plist.size();
    }
    return id;
}

// A proto's record (RK_PROTO: header, line per instruction, locals, upvalue names) and the
// strings it names. `names_whole`: its names are stored whatever the string budget left (a
// spilled stream describes a proto mid-run, when the budget may be spent).
static uint32_t recon_name_str(RoveRecon* R, TString* ts, bool whole)
{
    if (!whole || ts->len > 4096)
        return recon_str(R, ts);
    size_t keep = R->max_str;
    if (R->str_used + ts->len > R->max_str)
        R->max_str = R->str_used + ts->len;
    uint32_t id = recon_str(R, ts);
    R->max_str = keep;
    return id;
}

static void recon_emit_proto(RoveRecon* R, Proto* p, uint32_t id, bool names_whole)
{
    uint32_t name = p->debugname ? recon_name_str(R, p->debugname, names_whole) : 0;
    uint32_t src = p->source ? recon_name_str(R, p->source, names_whole) : 0;
    std::vector<uint32_t> lvn(p->sizelocvars), upn(p->sizeupvalues);
    for (int j = 0; j < p->sizelocvars; j++)
        lvn[j] = p->locvars[j].varname ? recon_name_str(R, p->locvars[j].varname, names_whole) : 0;
    for (int j = 0; j < p->sizeupvalues; j++)
        upn[j] = p->upvalues[j] ? recon_name_str(R, p->upvalues[j], names_whole) : 0;
    R->w.push_back(RK_PROTO | (uint64_t(id) << 32));
    R->w.push_back(uint64_t(uint32_t(p->linedefined)) | (uint64_t(p->numparams) << 32) | (uint64_t(p->is_vararg) << 40) | (uint64_t(p->sizeupvalues & 0xff) << 48));
    R->w.push_back(uint64_t(uint32_t(p->sizecode)) | (uint64_t(uint32_t(p->sizelocvars)) << 32));
    R->w.push_back(uint64_t(name) | (uint64_t(src) << 32));
    for (int j = 0; j < p->sizecode; j += 2)
    {
        uint64_t a = uint32_t(p->lineinfo ? luaG_getline(p, j) : 0);
        uint64_t b = (j + 1 < p->sizecode && p->lineinfo) ? uint32_t(luaG_getline(p, j + 1)) : 0;
        R->w.push_back(a | (b << 32));
    }
    for (int j = 0; j < p->sizelocvars; j++)
    {
        R->w.push_back(uint64_t(lvn[j]) | (uint64_t(p->locvars[j].reg) << 32));
        R->w.push_back(uint64_t(uint32_t(p->locvars[j].startpc)) | (uint64_t(uint32_t(p->locvars[j].endpc)) << 32));
    }
    for (int j = 0; j < p->sizeupvalues; j++)
        R->w.push_back(upn[j]);
}

static_assert(sizeof(TValue) == 16, "the Rust side addresses registers as base + 16 * r");

// Value tags of the stream (stable, whatever the VM's type order).
enum
{
    RV_NIL = 0,
    RV_BOOL = 1,
    RV_LIGHT = 2,
    RV_NUM = 3,
    RV_STR = 4,
    RV_TABLE = 5,
    RV_FN = 6,
    RV_UDATA = 7,
    RV_THREAD = 8,
    RV_BUF = 9,
    RV_VECTOR = 10,
    RV_OTHER = 11,
    RV_LOC = 0xFE,
};

static inline uint64_t recon_tag(int tt)
{
    switch (tt)
    {
    case LUA_TNIL:
        return RV_NIL;
    case LUA_TBOOLEAN:
        return RV_BOOL;
    case LUA_TLIGHTUSERDATA:
        return RV_LIGHT;
    case LUA_TNUMBER:
        return RV_NUM;
    case LUA_TSTRING:
        return RV_STR;
    case LUA_TTABLE:
        return RV_TABLE;
    case LUA_TFUNCTION:
        return RV_FN;
    case LUA_TUSERDATA:
        return RV_UDATA;
    case LUA_TTHREAD:
        return RV_THREAD;
    case LUA_TBUFFER:
        return RV_BUF;
    case LUA_TVECTOR:
        return RV_VECTOR;
    default:
        return RV_OTHER;
    }
}

static void recon_val(RoveRecon* R, ReconWords& out, const TValue* o)
{
    uint64_t a = recon_tag(o->tt);
    uint64_t b = 0;
    switch (o->tt)
    {
    case LUA_TNIL:
        break;
    case LUA_TBOOLEAN:
        b = bvalue(o) ? 1 : 0;
        break;
    case LUA_TNUMBER:
    {
        double d = nvalue(o);
        memcpy(&b, &d, 8);
        break;
    }
    case LUA_TSTRING:
        b = recon_str(R, tsvalue(o));
        break;
    case LUA_TLIGHTUSERDATA:
        b = uint64_t(uintptr_t(pvalue(o)));
        break;
    case LUA_TFUNCTION:
    {
        Closure* c = clvalue(o);
        b = uint64_t(uintptr_t(c));
        if (R->objs.insert(c).second)
        {
            recon_obj_added(R, c);
            R->w.push_back(RK_FN | (uint64_t(c->isC) << 8) | (c->isC ? 0 : uint64_t(recon_proto(R, c->l.p)) << 32));
            R->w.push_back(b);
            R->w.push_back(c->isC ? uint64_t(uintptr_t(c->c.f)) : 0);
        }
        break;
    }
    case LUA_TTABLE:
    case LUA_TUSERDATA:
    case LUA_TTHREAD:
    case LUA_TBUFFER:
        b = uint64_t(uintptr_t(gcvalue(o)));
        if (R->objs.insert(gcvalue(o)).second)
            recon_obj_added(R, gcvalue(o));
        if (o->tt == LUA_TBUFFER)
            a |= uint64_t(bufvalue(o)->len) << 32;
        break;
    default:
        if (iscollectable(o))
            b = uint64_t(uintptr_t(gcvalue(o)));
        break;
    }
    out.push_back(a);
    out.push_back(b);
}

static inline void recon_val_num(ReconWords& out, double d)
{
    uint64_t b;
    memcpy(&b, &d, 8);
    out.push_back(RV_NUM);
    out.push_back(b);
}

// The contents of a table the trace has not seen yet (once): what a read
// finds there when nothing in the trace wrote it.
static void recon_snap(RoveRecon* R, const TValue* t)
{
    if (!ttistable(t))
        return;
    LuaTable* h = hvalue(t);
    if (!R->snapped.insert(h).second)
        return;
    if (R->mark_ok)
        R->u_snapped.push_back(h);
    if (R->objs.insert(h).second)
        recon_obj_added(R, h);
    int sa = h->sizearray;
    int sn = h->node != &luaH_dummynode ? sizenode(h) : 0;
    if (R->snap_used + uint64_t(sa + sn) > R->max_snap || sa + sn > 65536)
    {
        R->w.push_back(RK_SNAP | (uint64_t(UINT32_MAX) << 32));
        R->w.push_back(uint64_t(uintptr_t(h)));
        R->w.push_back(0);
        return;
    }
    R->ssc.clear();
    uint32_t n = 0;
    for (int i = 0; i < sa; i++)
    {
        const TValue* v = &h->array[i];
        if (ttisnil(v))
            continue;
        recon_val_num(R->ssc, double(i + 1));
        recon_val(R, R->ssc, v);
        n++;
    }
    for (int i = 0; i < sn; i++)
    {
        LuaNode* nd = gnode(h, i);
        if (ttisnil(gval(nd)) || nd->key.tt == LUA_TDEADKEY)
            continue;
        TValue key;
        key.value = nd->key.value;
        memcpy(key.extra, nd->key.extra, sizeof(key.extra));
        key.tt = nd->key.tt;
        recon_val(R, R->ssc, &key);
        recon_val(R, R->ssc, gval(nd));
        n++;
    }
    R->snap_used += n;
    if (R->mark_ok)
        R->u_snapn += n;
    R->w.push_back(RK_SNAP | (uint64_t(n) << 32));
    R->w.push_back(uint64_t(uintptr_t(h)));
    R->w.push_back(uint64_t(uintptr_t(h->metatable)));
    R->w.insert(R->w.end(), R->ssc.begin(), R->ssc.end());
}

static ReconThread* recon_thread(RoveRecon* R, lua_State* L);

// The op at `pc` is the one the thread was preempted before (see ReconThread::rerun): not
// recorded again (a CALL's pending results would be flushed with its callee and arguments, a
// RETURN would pop its frame twice and start a phantom one, a loop's back edge would count an
// iteration twice). The mark goes at the thread's first op after the resume either way.
static bool recon_rerun(RoveRecon* R, lua_State* L, const Instruction* pc)
{
    auto it = R->th.find(L);
    if (it == R->th.end() || !it->second.rerun)
        return false;
    ReconThread& T = it->second;
    T.rerun = false;
    R->th_rerun--;
    CallInfo* ci = L->ci;
    return int(ci - L->base_ci) == T.rerun_depth && clvalue(ci->func) == T.rerun_cl && uint32_t(pc - T.rerun_cl->l.p->code) == T.rerun_pc;
}

// The host preempts L in its interrupt (rove_envlog_preempted): VM_INTERRUPT advanced savedpc
// past the op it runs before, and moves it back when the yield goes through.
static void recon_preempted(RoveRecon* R, lua_State* L)
{
    if (!R->on || L->ci == L->base_ci || !ttisfunction(L->ci->func) || clvalue(L->ci->func)->isC)
        return;
    Closure* cl = clvalue(L->ci->func);
    const Instruction* pc = L->ci->savedpc;
    if (!pc || pc <= cl->l.p->code || pc > cl->l.p->code + cl->l.p->sizecode)
        return;
    ReconThread* T = recon_thread(R, L);
    if (!T->rerun)
        R->th_rerun++;
    T->rerun = true;
    T->rerun_depth = int(L->ci - L->base_ci);
    T->rerun_cl = cl;
    T->rerun_pc = uint32_t(pc - 1 - cl->l.p->code);
}

static ReconThread* recon_thread(RoveRecon* R, lua_State* L)
{
    if (R->lastL == L)
        return R->lastT;
    auto it = R->th.find(L);
    if (it == R->th.end())
    {
        ReconThread t;
        t.tid = R->next_tid++;
        t.stack = L->stack;
        t.stacksize = L->stacksize;
        it = R->th.emplace(L, std::move(t)).first;
    }
    R->lastL = L;
    R->lastT = &it->second;
    return R->lastT;
}

static void recon_close_uv(RoveRecon* R, lua_State* L, StkId level)
{
    for (UpVal* uv = L->openupval; uv != nullptr && uv->v >= level; uv = uv->u.open.threadnext)
    {
        R->w.push_back(RK_MOVEUV);
        R->w.push_back(uint64_t(uintptr_t(uv->v)));
        R->w.push_back(uint64_t(uintptr_t(&uv->u.value)));
        recon_keep(R, 3);
    }
}

static inline void recon_header(RoveRecon* R, uint64_t w0, uint64_t w1)
{
    R->w.push_back(w0 | (uint64_t(R->sc.size() / 2) << 8));
    R->w.push_back(w1);
}

static void recon_flush_pending(RoveRecon* R, lua_State* L, ReconFrame& F, uint32_t pcnow)
{
    uint8_t kind = F.pend;
    F.pend = RP_NONE;
    if (kind == RP_FAST && pcnow != F.fast_call + 1)
        return; // the builtin declined: its fallback code and CALL follow
    if (kind == RP_REBASE)
        return;
    StkId ra = L->base + F.pend_ra;
    int n = F.pend_n < 0 ? int(L->top - ra) : F.pend_n;
    if (n < 0 || n > 4096)
        n = 0;
    R->sc.clear();
    for (int i = 0; i < n; i++)
        recon_val(R, R->sc, ra + i);
    uint64_t nv = R->sc.size() / 2;
    if (nv > 255)
    {
        R->sc.resize(255 * 2);
        nv = 255;
    }
    R->w.push_back(RK_POST | (nv << 8) | (uint64_t(F.pend_pc) << 32));
    R->w.push_back(F.serial);
    R->w.insert(R->w.end(), R->sc.begin(), R->sc.end());
}

static inline void recon_pend(ReconFrame& F, uint32_t pc, int ra, int n)
{
    F.pend = RP_REGS;
    F.pend_pc = pc;
    F.pend_ra = ra;
    F.pend_n = n;
}

static inline TValue* recon_k(Proto* p, uint32_t i)
{
    return i < uint32_t(p->sizek) ? &p->k[i] : nullptr;
}

static void recon_upref(RoveRecon* R, Closure* cl, int idx, const TValue** val, uint64_t* loc)
{
    TValue* ur = &cl->l.uprefs[idx];
    if (ttisupval(ur))
    {
        UpVal* uv = upvalue(ur);
        *val = uv->v;
        *loc = uint64_t(uintptr_t(uv->v));
    }
    else
    {
        *val = ur;
        *loc = uint64_t(uintptr_t(ur));
    }
}

// A frame no traced caller covers: does it start a region? Counts the
// invocation either way (a closure's first always may).
static bool recon_new_region(RoveRecon* R, Closure* cl, Proto* p, uint32_t* rg)
{
    uint32_t& cc = R->starts[cl];
    uint32_t& pcn = R->starts[p];
    bool ok = cc < K_CLOSURE && (pcn < K_PROTO || cc == 0);
    if (cc < UINT32_MAX)
        cc++;
    if (pcn < UINT32_MAX)
        pcn++;
    if (!ok && R->retrace && !R->retry.empty())
    {
        // A closure whose region was cut: traced again on its 2nd, 4th, 8th, 16th later call.
        auto it = R->retry.find(cl);
        if (it != R->retry.end() && it->second.wait && ++it->second.seen >= it->second.wait)
        {
            it->second.wait = 0;
            ok = true;
            R->retraced++;
        }
    }
    if (!ok)
        return false;
    if (R->window_ops && R->traced >= R->next_window)
    {
        // A new window (between regions): what was described is described again after it.
        R->next_window = R->traced + R->window_ops;
        R->objs.clear();
        R->snapped.clear();
        R->windows++;
        R->w.push_back(RK_WINDOW);
    }
    *rg = uint32_t(R->regions.size());
    R->regions.push_back(ReconRegion{0, recon_proto(R, p), cl, true, 0, 0, recon_wlen(R), 0});
    // The newest region can be rolled back (the one before cannot any more).
    R->mark_region = *rg;
    R->mark_ok = true;
    R->mark = recon_wlen(R);
    R->u_strs.clear();
    R->u_objs.clear();
    R->u_snapped.clear();
    R->u_strbytes = 0;
    R->u_snapn = 0;
    R->replay.clear();
    R->u_written.clear();
    R->u_written_all = false;
    return true;
}

// The newest region's records out of the stream again (recon_cut_region).
static void recon_rollback(RoveRecon* R, ReconRegion& G)
{
    if (R->spill)
        R->rolled_words += recon_wlen(R) - std::min(recon_wlen(R), R->mark); // the reader drops it (RCUT rolled)
    else
        R->w.resize(R->mark);
    for (const TString* t : R->u_strs)
        R->strs.erase(t);
    for (const void* o : R->u_objs)
        R->objs.erase(o);
    for (const void* o : R->u_snapped)
        R->snapped.erase(o);
    if (R->u_written_all)
        R->snapped.clear();
    else
        for (const void* o : R->u_written)
            R->snapped.erase(o);
    R->str_used -= std::min(R->str_used, R->u_strbytes);
    R->snap_used -= std::min(R->snap_used, R->u_snapn);
    if (!R->spill)
        R->w.insert(R->w.end(), R->replay.begin(), R->replay.end());
    R->traced -= std::min(R->traced, G.ops);
    R->mark_ok = false;
    R->mark_region = UINT32_MAX;
    R->u_strs.clear();
    R->u_objs.clear();
    R->u_snapped.clear();
    R->replay.clear();
    R->u_written.clear();
    R->u_written_all = false;
}

// Region `rg` stops (its budget, or plumbing): the frames of it on this thread
// are left (UNWIND, innermost first), ones on other threads when next seen.
static void recon_cut_region(RoveRecon* R, lua_State* L, ReconThread* T, uint32_t rg, int why)
{
    ReconRegion& G = R->regions[rg];
    G.alive = false;
    R->rcut++;
    R->starts[G.cl] = K_CLOSURE; // it would run past again: its later calls start no region
    if (R->retrace && why != 2)
    {
        // envdeep: ... unless it is traced again, at its 2nd, 4th, 8th and 16th later call (a
        // later call may be smaller); a function cut 4 times is not.
        uint32_t& pc = R->pcuts[G.cl->l.p];
        ReconRetry& rt = R->retry[G.cl];
        rt.cuts++;
        if (++pc < 4 && rt.cuts <= 4)
        {
            rt.wait = 1u << rt.cuts;
            rt.seen = 0;
        }
        else
            rt.wait = 0;
    }
    bool rolled = R->mark_ok && R->mark_region == rg;
    if (rolled)
        recon_rollback(R, G);
    size_t at = R->w.size();
    for (size_t i = T->fr.size(); i-- > 0;)
    {
        ReconFrame& f = T->fr[i];
        if (!f.traced || f.region != rg)
            continue;
        if (!rolled)
        {
            R->w.push_back(RK_UNWIND);
            R->w.push_back(f.serial);
        }
        f.traced = false;
        f.skip = false; // (what it calls after the cut starts regions of its own again)
        if (f.pend != RP_REBASE)
            f.pend = RP_NONE;
        CallInfo* fci = L->base_ci + f.depth;
        if (fci <= L->ci)
            fci->flags |= ROVE_CALLINFO_NORECON; // its ops dispatch untraced from here
    }
    R->w.push_back(RK_RCUT | (uint64_t(why) << 8) | (uint64_t(rolled ? 1 : 0) << 16));
    R->w.push_back(G.root);
    R->w.push_back(G.ops);
    R->w.push_back(G.proto);
    if (!rolled && R->mark_ok && !R->spill)
        R->replay.insert(R->replay.end(), R->w.begin() + at, R->w.end());
}

// The tables an op may write: a store's table, SETLIST's, a C function's table
// arguments (table.insert, rawset, table.sort ...), a builtin's first argument.
template<typename Fn>
static inline void recon_each_written(lua_State* L, Proto* p, uint32_t ipc, Instruction insn, StkId base, Fn fn)
{
    uint8_t op = uint8_t(LUAU_INSN_OP(insn));
    int A = LUAU_INSN_A(insn), B = LUAU_INSN_B(insn), C = LUAU_INSN_C(insn);
    switch (op)
    {
    case LOP_SETTABLE:
    case LOP_SETTABLEKS:
    case LOP_SETTABLEN:
        if (ttistable(base + B))
            fn(hvalue(base + B));
        break;
    case LOP_SETLIST:
        if (ttistable(base + A))
            fn(hvalue(base + A));
        break;
    case LOP_CALL:
    {
        StkId fa = base + A;
        if (!ttisfunction(fa) || !clvalue(fa)->isC)
            break;
        int nargs = B == 0 ? int(L->top - fa - 1) : B - 1;
        if (nargs < 0 || nargs > 250)
            nargs = 0;
        for (int i = 1; i <= nargs; i++)
            if (ttistable(fa + i))
                fn(hvalue(fa + i));
        break;
    }
    case LOP_FASTCALL:
    {
        uint32_t callpc = ipc + 1 + uint32_t(C);
        if (callpc < uint32_t(p->sizecode) && LUAU_INSN_OP(p->code[callpc]) == LOP_CALL)
        {
            StkId a1 = base + LUAU_INSN_A(p->code[callpc]) + 1;
            if (a1 < L->top && ttistable(a1))
                fn(hvalue(a1));
        }
        break;
    }
    case LOP_FASTCALL1:
    case LOP_FASTCALL2:
    case LOP_FASTCALL2K:
    case LOP_FASTCALL3:
        if (ttistable(base + B))
            fn(hvalue(base + B));
        break;
    default:
        break;
    }
}

static inline bool recon_arith_builtin(int bf)
{
    // math.*, bit32.*, string.byte / char, buffer reads and writes (LuauBuiltinFunction ids)
    return (bf >= 2 && bf <= 39) || bf == 41 || bf == 42 || (bf >= 46 && bf <= 48) || bf == 55 || bf == 56 || bf == 59 || (bf >= 64 && bf <= 77);
}

// envdeep loop skip. A back edge (JUMPBACK, FORNLOOP, FORGLOOP) ends an iteration of the loop it
// closes; its hash is the sum of the pcs run since the last one (a multiset: nested loops and
// branches included). A loop whose last 64 iterations brought no hash it had not seen (after at
// least 32) is skipped: the frame's ops are followed, not recorded, until the loop brings a new
// one, its pc leaves the loop, or the frame returns. Only regions past skip_after recorded ops.
// A loop is folded only after 2048 iterations (in all its runs): a cipher's loops over a message
// (RC4's PRGA, a block loop) stay whole the first times they run, so they are rebuilt; an
// interpreter's dispatch loop or a decompressor runs far past it. (At 32, RC4 in the envbudget
// loader case was folded and no longer named in deep.)
static const uint32_t SKIP_MIN_ITERS = 2048;
static const uint32_t SKIP_STALE = 64;
static const size_t SKIP_SEEN_CAP = 4096;
static const size_t SKIP_LOOPS_CAP = 1 << 17;
// Following a folded loop costs about as much as recording it, minus the memory: a loop folded for
// SKIP_FOLD_MAX ops (in all, in one call) is stopped like a call past its budget (5; traced again on a later call), and
// once the run has folded SKIP_RUN_MAX ops a folded loop is stopped after SKIP_FOLD_LATE. (A
// qa1-style script that loops 1.4 billion ops otherwise runs 10x slower than with deep's old cut.)
static const uint64_t SKIP_FOLD_MAX = 4u << 20;
static const uint64_t SKIP_RUN_MAX = 96u << 20;
static const uint64_t SKIP_FOLD_LATE = 1u << 16;

static inline uint64_t recon_mix(uint32_t pc)
{
    uint64_t x = uint64_t(pc) * 0x9E3779B97F4A7C15ull;
    return x ^ (x >> 29);
}

// The back edge's target, or UINT32_MAX (not a back edge).
static inline uint32_t recon_back_target(uint8_t op, Instruction insn, uint32_t ipc)
{
    switch (op)
    {
    case LOP_JUMPBACK:
    case LOP_FORNLOOP:
    case LOP_FORGLOOP:
    {
        int64_t t = int64_t(ipc) + 1 + LUAU_INSN_D(insn);
        return t >= 0 && uint32_t(t) <= ipc ? uint32_t(t) : UINT32_MAX;
    }
    default:
        return UINT32_MAX;
    }
}

// An iteration of the loop at `target` ended: true when its hash is one the loop had not seen.
static bool recon_iteration(RoveRecon* R, ReconFrame& F, uint32_t target, ReconLoop** out)
{
    if (R->loops.size() >= SKIP_LOOPS_CAP)
        R->loops.clear();
    ReconLoop& lp = R->loops[(uint64_t(F.serial) << 32) | target];
    uint64_t ih = F.h - lp.h_at;
    lp.h_at = F.h;
    lp.iters++;
    *out = &lp;
    if (lp.iters == 1)
        return true; // (its first end: the hash spans what ran before the loop)
    bool fresh = false;
    if (!lp.full)
    {
        fresh = lp.seen.insert(ih).second;
        if (lp.seen.size() >= SKIP_SEEN_CAP)
            lp.full = true; // too varied: never skipped
    }
    else
        fresh = true;
    lp.stale = fresh ? 0 : lp.stale + 1;
    return fresh;
}

static void recon_resume(RoveRecon* R, ReconFrame& F)
{
    F.skip = false;
    R->w.push_back(RK_LRESUME | (uint64_t(F.sk_nloc) << 8) | (uint64_t(F.sk_over ? 1 : 0) << 16));
    R->w.push_back(F.serial);
    R->w.push_back(F.sk_ops);
    R->w.push_back(F.sk_iters);
    for (int i = 0; i < F.sk_nloc; i++)
        R->w.push_back(F.sk_loc[i]);
}

extern "C" void rove_envlog_recon_op(lua_State* L, const Instruction* pc)
{
    RoveEnvlog* E = L->global->rovepins;
    if (!E || !E->active || !E->recon || !E->recon->on)
        return;
    RoveRecon* R = E->recon;
    if (R->th_rerun && recon_rerun(R, L, pc))
        return;
    R->ops++;
    if (R->spill && R->w.size() >= R->chunk_words)
        recon_handoff(R);
    if (recon_live(R) > R->max_words + (R->max_words >> 4))
    {
        recon_stop(R, 1); // (records no region can take back)
        return;
    }
    ReconThread* T = recon_thread(R, L);
    if (T->stack != L->stack)
    {
        R->w.push_back(RK_RESTACK);
        R->w.push_back(uint64_t(uintptr_t(T->stack)));
        R->w.push_back(uint64_t(uintptr_t(L->stack)));
        R->w.push_back(uint64_t(T->stacksize) * sizeof(TValue));
        recon_keep(R, 4);
        T->stack = L->stack;
        T->stacksize = L->stacksize;
    }
    CallInfo* ci = L->ci;
    Closure* cl = clvalue(ci->func);
    Proto* p = cl->l.p;
    int depth = int(ci - L->base_ci);
    ptrdiff_t boff = L->base - L->stack;
    uint32_t ipc = uint32_t(pc - p->code);

    while (!T->fr.empty())
    {
        ReconFrame& f = T->fr.back();
        if (f.depth > depth)
        {
            if (f.traced)
            {
                R->w.push_back(RK_UNWIND);
                R->w.push_back(f.serial);
                if (f.region != R->mark_region)
                    recon_keep(R, 2);
            }
            T->fr.pop_back();
            continue;
        }
        if (f.depth == depth && (f.cl != cl || f.boff != boff))
        {
            if (f.cl == cl && f.pend == RP_REBASE)
            {
                f.pend = RP_NONE;
                f.boff = boff;
                if (f.traced)
                {
                    R->w.push_back(RK_REBASE);
                    R->w.push_back(f.serial);
                    R->w.push_back(uint64_t(uintptr_t(L->base)));
                }
                break;
            }
            if (f.traced)
            {
                R->w.push_back(RK_UNWIND);
                R->w.push_back(f.serial);
                if (f.region != R->mark_region)
                    recon_keep(R, 2);
            }
            T->fr.pop_back();
            continue;
        }
        break;
    }
    if (T->fr.empty() || T->fr.back().depth < depth)
    {
        ReconFrame* up = T->fr.empty() ? nullptr : &T->fr.back();
        bool quiet = up && (up->quiet || up->skip);
        bool inherit = up && up->traced && !quiet && R->regions[up->region].alive;
        if (!inherit && !quiet && (R->traced >= R->max_ops - (R->max_ops >> 4) || recon_live(R) >= R->max_words - (R->max_words >> 4)))
        {
            // Nearly full: no room for another region (the trace stops, its hook with it).
            recon_stop(R, 1);
            return;
        }
        uint32_t rg = inherit ? up->region : 0;
        bool tr = inherit || (!quiet && recon_new_region(R, cl, p, &rg));
        ReconFrame nf;
        nf.traced = tr;
        nf.skip = false;
        nf.quiet = quiet;
        nf.sk_nloc = 0;
        nf.sk_over = false;
        nf.sk_lo = nf.sk_hi = nf.sk_target = 0;
        nf.h = 0;
        nf.sk_ops = 0;
        nf.sk_iters = 0;
        nf.region = rg;
        nf.depth = depth;
        nf.cl = cl;
        nf.base = L->base;
        nf.boff = boff;
        nf.serial = tr ? R->next_serial++ : 0;
        nf.pend = RP_NONE;
        nf.pend_pc = 0;
        nf.pend_ra = 0;
        nf.pend_n = 0;
        nf.fast_call = 0;
        if (!tr)
        {
            T->fr.push_back(nf);
            goto frame_known;
        }
        if (!inherit)
            R->regions[rg].root = nf.serial;
        uint32_t parent = inherit ? up->serial : 0;
        int nargs = p->numparams;
        if (p->is_vararg && ipc == 0)
            nargs = int(L->top - L->base);
        if (nargs < 0 || nargs > 255)
            nargs = 0;
        R->sc.clear();
        recon_val(R, R->sc, ci->func); // describes the closure
        R->sc.clear();
        for (int i = 0; i < nargs; i++)
            recon_val(R, R->sc, L->base + i);
        uint32_t pid = recon_proto(R, p);
        recon_header(R, RK_ENTER | (uint64_t(ipc) << 32), uint64_t(nf.serial) | (uint64_t(parent) << 32));
        R->w.push_back(uint64_t(uintptr_t(cl)));
        R->w.push_back(uint64_t(pid) | (uint64_t(T->tid) << 32));
        R->w.push_back(uint64_t(uintptr_t(L->base)));
        R->w.push_back(uint64_t(uint32_t(depth)) | (uint64_t(uint32_t(nargs)) << 32));
        R->w.insert(R->w.end(), R->sc.begin(), R->sc.end());
        T->fr.push_back(nf);
    }
frame_known:
    ReconFrame& F = T->fr.back();
    Instruction insn = *pc;
    uint8_t op = uint8_t(LUAU_INSN_OP(insn));
    if (F.traced && !R->regions[F.region].alive)
    {
        // its region stopped while another thread ran
        R->w.push_back(RK_UNWIND);
        R->w.push_back(F.serial);
        recon_keep(R, 2);
        F.traced = false;
        F.skip = false;
        if (F.pend != RP_REBASE)
            F.pend = RP_NONE;
    }
    if (!F.traced)
    {
        // Not recorded; the frame is still followed (depth, rebase), and upvalues it
        // closes still move (a traced closure may have written them). Its other ops
        // dispatch past this hook from now on (lvmexecute.cpp kHookRecon).
        ci->flags |= ROVE_CALLINFO_NORECON;
        // A table it writes is snapshotted again when traced code next reads it (the
        // first snapshot no longer holds).
        if (!R->snapped.empty())
            recon_each_written(L, p, ipc, insn, L->base, [R](LuaTable* h) { R->snapped.erase(h); });
        if (op == LOP_PREPVARARGS)
            F.pend = RP_REBASE;
        else if (op == LOP_CLOSEUPVALS)
            recon_close_uv(R, L, L->base + LUAU_INSN_A(insn));
        else if (op == LOP_RETURN)
        {
            recon_close_uv(R, L, L->base);
            T->fr.pop_back();
        }
        return;
    }
    if (F.pend != RP_NONE)
        recon_flush_pending(R, L, F, ipc);
    bool resumed = false;
    if (F.skip)
    {
        // A skipped loop: followed (its hash, what it writes), not recorded.
        bool leave = ipc < F.sk_lo || ipc > F.sk_hi || op == LOP_RETURN;
        if (!leave)
        {
            F.h += recon_mix(ipc);
            uint32_t tg = recon_back_target(op, insn, ipc);
            if (tg != UINT32_MAX)
            {
                ReconLoop* lp;
                bool fresh = recon_iteration(R, F, tg, &lp);
                if (tg == F.sk_target)
                {
                    if (fresh)
                        leave = true; // a new phase: recorded from this op on
                    else
                        F.sk_iters++;
                }
            }
        }
        if (!leave && R->regions[F.region].alive &&
            (R->regions[F.region].folded >= SKIP_FOLD_MAX || (R->skipped >= SKIP_RUN_MAX && F.sk_ops >= SKIP_FOLD_LATE)))
        {
            recon_cut_region(R, L, T, F.region, 5);
            return;
        }
        if (!leave)
        {
            F.sk_ops++;
            R->skipped++;
            R->regions[F.region].folded++;
            if (!R->snapped.empty())
                recon_each_written(L, p, ipc, insn, L->base, [R](LuaTable* h) { R->snapped.erase(h); });
            if (op == LOP_SETUPVAL)
            {
                const TValue* v;
                uint64_t loc;
                recon_upref(R, cl, LUAU_INSN_B(insn), &v, &loc);
                bool have = false;
                for (int i = 0; i < F.sk_nloc; i++)
                    have = have || F.sk_loc[i] == loc;
                if (!have)
                {
                    if (F.sk_nloc < 8)
                        F.sk_loc[F.sk_nloc++] = loc;
                    else
                        F.sk_over = true;
                }
            }
            else if (op == LOP_CLOSEUPVALS)
                recon_close_uv(R, L, L->base + LUAU_INSN_A(insn));
            return;
        }
        recon_resume(R, F);
        resumed = true;
    }
    {
        if (R->mark_ok && F.region != R->mark_region)
            R->mark_ok = false; // another region's records follow the mark
        ReconRegion& G = R->regions[F.region];
        R->traced++;
        G.ops++;
        if (op >= LOP_ADD && op <= LOP_POWK)
            G.arith++;
        else if (op == LOP_IDIV || op == LOP_IDIVK || op == LOP_SUBRK || op == LOP_DIVRK || op == LOP_MINUS)
            G.arith++;
        else if ((op == LOP_FASTCALL || op == LOP_FASTCALL1 || op == LOP_FASTCALL2 || op == LOP_FASTCALL2K || op == LOP_FASTCALL3) &&
                 recon_arith_builtin(LUAU_INSN_A(insn)))
            G.arith++;
        else if (op == LOP_CALL)
        {
            // a builtin on a number (bit32 through a table, a VM's builtin calls)
            StkId fa = L->base + LUAU_INSN_A(insn);
            if (ttisfunction(fa) && clvalue(fa)->isC && LUAU_INSN_B(insn) != 1 && fa + 1 < L->top && ttisnumber(fa + 1))
                G.arith++;
        }
        int why = G.ops > R->region_ops ? 1 : (G.ops == PLUMB_OPS && G.arith * 1024 < PLUMB_OPS) ? 2 : 0;
        // A region that can no longer be taken back (other records follow its own) stops alone
        // once the stream has grown by a quarter of what was free when it started (4; its
        // records stay; the growth includes what other regions recorded meanwhile).
        // Deep's per-call op budget (8x) outgrew its record memory (4x): LuaAuth's main chunk,
        // its decompressor and a callback, each too interleaved to be taken back, filled all of
        // it and stopped the run for what came after. (The newest region is taken back when the
        // memory is full, at no cost: no bound for it.)
        if (!why && (G.ops & 1023) == 0 && recon_wlen(R) > G.w0 && !(R->mark_ok && R->mark_region == F.region))
        {
            size_t free0 = R->max_words > G.w0 ? R->max_words - G.w0 : 0;
            if (recon_wlen(R) - G.w0 > (free0 >> 2))
                why = 4;
        }
        if (!why && (R->traced > R->max_ops || recon_live(R) > R->max_words))
        {
            if (!(R->mark_ok && R->mark_region == F.region))
            {
                recon_stop(R, 1); // the run's budget, and this region cannot be taken back
                return;
            }
            why = 3;
        }
        if (why)
        {
            recon_cut_region(R, L, T, F.region, why);
            // this op is not recorded; the rest of the frame is followed untraced
            if (!R->snapped.empty())
                recon_each_written(L, p, ipc, insn, L->base, [R](LuaTable* h) { R->snapped.erase(h); });
            if (op == LOP_RETURN)
            {
                recon_close_uv(R, L, L->base);
                T->fr.pop_back();
            }
            else if (op == LOP_PREPVARARGS)
                F.pend = RP_REBASE;
            return;
        }
    }

    uint32_t aux = (ipc + 1 < uint32_t(p->sizecode)) ? pc[1] : 0;
    StkId base = L->base;
    int A = LUAU_INSN_A(insn), B = LUAU_INSN_B(insn), C = LUAU_INSN_C(insn);
    if (R->mark_ok && !R->u_written_all)
        recon_each_written(L, p, ipc, insn, base, [R](LuaTable* h) {
            if (R->snapped.count(h))
            {
                if (R->u_written.size() >= U_WRITTEN_CAP)
                    R->u_written_all = true;
                else
                    R->u_written.push_back(h);
            }
        });
    R->sc.clear();
    bool rec = true;
    uint64_t extra = 0; // w1's high half: a fast call's CALL register
    switch (op)
    {
    case LOP_NOP:
    case LOP_BREAK:
    case LOP_COVERAGE:
    case LOP_CAPTURE:
    case LOP_NATIVECALL:
        rec = false;
        break;
    case LOP_PREPVARARGS:
        rec = false;
        F.pend = RP_REBASE;
        break;
    case LOP_LOADNIL:
    case LOP_LOADB:
    case LOP_LOADN:
    case LOP_LOADK:
    case LOP_LOADKX:
    case LOP_GETGLOBAL:
    case LOP_GETIMPORT:
    case LOP_NEWCLOSURE:
    case LOP_DUPCLOSURE:
    case LOP_NEWTABLE:
    case LOP_DUPTABLE:
        if (op == LOP_GETGLOBAL)
            if (TValue* kv = recon_k(p, aux))
                recon_val(R, R->sc, kv);
        recon_pend(F, ipc, A, 1);
        break;
    case LOP_MOVE:
        recon_val(R, R->sc, base + B);
        break;
    case LOP_SETGLOBAL:
        recon_val(R, R->sc, base + A);
        if (TValue* kv = recon_k(p, aux))
            recon_val(R, R->sc, kv);
        break;
    case LOP_GETUPVAL:
    case LOP_SETUPVAL:
    {
        const TValue* v;
        uint64_t loc;
        recon_upref(R, cl, B, &v, &loc);
        recon_val(R, R->sc, op == LOP_GETUPVAL ? v : base + A);
        R->sc.push_back(RV_LOC); // the location as a pseudo-value
        R->sc.push_back(loc);
        break;
    }
    case LOP_CLOSEUPVALS:
        recon_close_uv(R, L, base + A);
        rec = false;
        break;
    case LOP_GETTABLE:
        recon_snap(R, base + B);
        recon_val(R, R->sc, base + B);
        recon_val(R, R->sc, base + C);
        recon_pend(F, ipc, A, 1);
        break;
    case LOP_SETTABLE:
        recon_snap(R, base + B);
        recon_val(R, R->sc, base + B);
        recon_val(R, R->sc, base + C);
        recon_val(R, R->sc, base + A);
        break;
    case LOP_GETTABLEKS:
    case LOP_GETUDATAKS:
        recon_snap(R, base + B);
        recon_val(R, R->sc, base + B);
        if (TValue* kv = recon_k(p, aux))
            recon_val(R, R->sc, kv);
        recon_pend(F, ipc, A, 1);
        break;
    case LOP_SETTABLEKS:
    case LOP_SETUDATAKS:
        recon_snap(R, base + B);
        recon_val(R, R->sc, base + B);
        if (TValue* kv = recon_k(p, aux))
            recon_val(R, R->sc, kv);
        recon_val(R, R->sc, base + A);
        break;
    case LOP_GETTABLEN:
        recon_snap(R, base + B);
        recon_val(R, R->sc, base + B);
        recon_val_num(R->sc, double(C + 1));
        recon_pend(F, ipc, A, 1);
        break;
    case LOP_SETTABLEN:
        recon_snap(R, base + B);
        recon_val(R, R->sc, base + B);
        recon_val_num(R->sc, double(C + 1));
        recon_val(R, R->sc, base + A);
        break;
    case LOP_NAMECALL:
    case LOP_NAMECALLUDATA:
        recon_snap(R, base + B);
        recon_val(R, R->sc, base + B);
        if (TValue* kv = recon_k(p, aux))
            recon_val(R, R->sc, kv);
        recon_pend(F, ipc, A, 2);
        break;
    case LOP_CALL:
    {
        int nargs = B == 0 ? int(L->top - (base + A) - 1) : B - 1;
        if (nargs < 0 || nargs > 250)
            nargs = 0;
        for (int i = 0; i <= nargs; i++)
            recon_val(R, R->sc, base + A + i);
        recon_pend(F, ipc, A, C == 0 ? -1 : C - 1);
        break;
    }
    case LOP_RETURN:
    {
        int n = B == 0 ? int(L->top - (base + A)) : B - 1;
        if (n < 0 || n > 250)
            n = 0;
        for (int i = 0; i < n; i++)
            recon_val(R, R->sc, base + A + i);
        break;
    }
    case LOP_JUMPIF:
    case LOP_JUMPIFNOT:
        recon_val(R, R->sc, base + A);
        break;
    case LOP_JUMPIFEQ:
    case LOP_JUMPIFLE:
    case LOP_JUMPIFLT:
    case LOP_JUMPIFNOTEQ:
    case LOP_JUMPIFNOTLE:
    case LOP_JUMPIFNOTLT:
        recon_val(R, R->sc, base + A);
        recon_val(R, R->sc, base + (aux & 0xff));
        break;
    case LOP_JUMPXEQKNIL:
        recon_val(R, R->sc, base + A);
        break;
    case LOP_JUMPXEQKB:
        recon_val(R, R->sc, base + A);
        R->sc.push_back(RV_BOOL);
        R->sc.push_back(aux & 1);
        break;
    case LOP_JUMPXEQKN:
    case LOP_JUMPXEQKS:
        recon_val(R, R->sc, base + A);
        if (TValue* kv = recon_k(p, aux & 0xffffff))
            recon_val(R, R->sc, kv);
        break;
    case LOP_ADD:
    case LOP_SUB:
    case LOP_MUL:
    case LOP_DIV:
    case LOP_MOD:
    case LOP_POW:
    case LOP_IDIV:
    case LOP_AND:
    case LOP_OR:
        recon_val(R, R->sc, base + B);
        recon_val(R, R->sc, base + C);
        recon_pend(F, ipc, A, 1);
        break;
    case LOP_ADDK:
    case LOP_SUBK:
    case LOP_MULK:
    case LOP_DIVK:
    case LOP_MODK:
    case LOP_POWK:
    case LOP_IDIVK:
    case LOP_ANDK:
    case LOP_ORK:
        recon_val(R, R->sc, base + B);
        if (TValue* kv = recon_k(p, C))
            recon_val(R, R->sc, kv);
        recon_pend(F, ipc, A, 1);
        break;
    case LOP_SUBRK:
    case LOP_DIVRK:
        if (TValue* kv = recon_k(p, B))
            recon_val(R, R->sc, kv);
        recon_val(R, R->sc, base + C);
        recon_pend(F, ipc, A, 1);
        break;
    case LOP_CONCAT:
        for (int i = B; i <= C; i++)
            recon_val(R, R->sc, base + i);
        recon_pend(F, ipc, A, 1);
        break;
    case LOP_NOT:
    case LOP_MINUS:
    case LOP_LENGTH:
        if (op == LOP_LENGTH)
            recon_snap(R, base + B);
        recon_val(R, R->sc, base + B);
        recon_pend(F, ipc, A, 1);
        break;
    case LOP_SETLIST:
    {
        int n = C == 0 ? int(L->top - (base + B)) : C - 1;
        if (n < 0 || n > 4096)
            n = 0;
        recon_snap(R, base + A);
        recon_val(R, R->sc, base + A);
        recon_val_num(R->sc, double(aux));
        for (int i = 0; i < n; i++)
            recon_val(R, R->sc, base + B + i);
        break;
    }
    case LOP_FORNPREP:
    case LOP_FORNLOOP:
        recon_val(R, R->sc, base + A);
        recon_val(R, R->sc, base + A + 1);
        recon_val(R, R->sc, base + A + 2);
        if (op == LOP_FORNLOOP)
            recon_pend(F, ipc, A + 2, 1);
        break;
    case LOP_FORGPREP:
    case LOP_FORGPREP_INEXT:
    case LOP_FORGPREP_NEXT:
        recon_snap(R, base + A + 1);
        recon_val(R, R->sc, base + A);
        recon_val(R, R->sc, base + A + 1);
        recon_val(R, R->sc, base + A + 2);
        recon_pend(F, ipc, A, 3);
        break;
    case LOP_FORGLOOP:
        recon_val(R, R->sc, base + A);
        recon_val(R, R->sc, base + A + 1);
        recon_val(R, R->sc, base + A + 2);
        recon_pend(F, ipc, A + 3, int(aux & 0xff));
        break;
    case LOP_GETVARARGS:
        recon_pend(F, ipc, A, B == 0 ? -1 : B - 1);
        break;
    case LOP_FASTCALL:
    case LOP_FASTCALL1:
    case LOP_FASTCALL2:
    case LOP_FASTCALL2K:
    case LOP_FASTCALL3:
    {
        uint32_t callpc = ipc + 1 + uint32_t(C);
        if (callpc >= uint32_t(p->sizecode) || LUAU_INSN_OP(p->code[callpc]) != LOP_CALL)
        {
            rec = false;
            break;
        }
        Instruction call = p->code[callpc];
        int ca = LUAU_INSN_A(call);
        extra = uint64_t(uint32_t(ca));
        if (op == LOP_FASTCALL)
        {
            int nargs = LUAU_INSN_B(call) == 0 ? int(L->top - (base + ca) - 1) : int(LUAU_INSN_B(call)) - 1;
            if (nargs < 0 || nargs > 250)
                nargs = 0;
            for (int i = 1; i <= nargs; i++)
                recon_val(R, R->sc, base + ca + i);
        }
        else
        {
            recon_val(R, R->sc, base + B);
            if (op == LOP_FASTCALL2)
                recon_val(R, R->sc, base + (aux & 0xff));
            else if (op == LOP_FASTCALL2K)
            {
                if (TValue* kv = recon_k(p, aux))
                    recon_val(R, R->sc, kv);
            }
            else if (op == LOP_FASTCALL3)
            {
                recon_val(R, R->sc, base + (aux & 0xff));
                recon_val(R, R->sc, base + ((aux >> 8) & 0xff));
            }
        }
        int nres = int(LUAU_INSN_C(call)) - 1;
        F.pend = RP_FAST;
        F.pend_pc = ipc;
        F.pend_ra = ca;
        F.pend_n = nres;
        F.fast_call = callpc;
        break;
    }
    default:
        // An op the reconstruction does not model: the Rust side forgets
        // what it knew of the frame's registers (their next reads are leaves).
        break;
    }
    if (!rec)
        return;
    uint64_t nv = R->sc.size() / 2;
    if (nv > 255)
    {
        R->sc.resize(255 * 2);
        nv = 255;
    }
    R->w.push_back(RK_OP | (nv << 8) | (uint64_t(op) << 16) | (uint64_t(ipc) << 32));
    R->w.push_back(uint64_t(F.serial) | (extra << 32));
    R->w.push_back(uint64_t(insn) | (uint64_t(aux) << 32));
    R->w.insert(R->w.end(), R->sc.begin(), R->sc.end());
    if (R->skip_after && !resumed && R->regions[F.region].ops >= R->skip_after)
    {
        F.h += recon_mix(ipc);
        uint32_t tg = recon_back_target(op, insn, ipc);
        if (tg != UINT32_MAX)
        {
            ReconLoop* lp;
            recon_iteration(R, F, tg, &lp);
            if (lp->iters >= SKIP_MIN_ITERS && lp->stale >= SKIP_STALE && !lp->full)
            {
                F.skip = true;
                F.sk_lo = tg;
                F.sk_hi = ipc;
                F.sk_target = tg;
                F.sk_ops = 0;
                F.sk_iters = 0;
                F.sk_nloc = 0;
                F.sk_over = false;
                R->skips++;
                R->w.push_back(RK_LSKIP | (uint64_t(ipc) << 32));
                R->w.push_back(uint64_t(F.serial) | (uint64_t(lp->iters) << 32));
            }
        }
    }
    if (op == LOP_RETURN)
    {
        recon_close_uv(R, L, base);
        T->fr.pop_back();
    }
}

// A freed object the trace named by address: the address can be reused.
static void recon_freeobj(RoveRecon* R, GCObject* o)
{
    if (!R->on)
        return;
    if (o->gch.tt == LUA_TSTRING)
    {
        auto it = R->strs.find(&o->ts);
        if (it == R->strs.end())
            return;
        R->w.push_back(RK_FREE | (1u << 8) | (uint64_t(it->second) << 32));
        R->w.push_back(uint64_t(uintptr_t(o)));
        recon_keep(R, 2);
        R->strs.erase(it);
        return;
    }
    if (o->gch.tt == LUA_TFUNCTION)
    {
        R->starts.erase(o);
        if (!R->retry.empty())
            R->retry.erase(o);
    }
    if (R->objs.erase(o))
    {
        R->snapped.erase(o);
        R->w.push_back(RK_FREE);
        R->w.push_back(uint64_t(uintptr_t(o)));
        recon_keep(R, 2);
    }
}

// Starts recording (rove_envlog_begin has run). Budgets: traced ops, stream
// words, snapshot entries, string bytes (the run's); ops of one region.
extern "C" void rove_envlog_recon_config(lua_State* L, uint64_t max_ops, uint64_t max_words, uint64_t max_snap, uint64_t max_str, uint64_t region_ops)
{
    RoveEnvlog* E = L->global->rovepins;
    if (!E || E->recon)
        return;
    RoveRecon* R = new RoveRecon();
    R->max_ops = max_ops;
    R->max_words = size_t(max_words);
    R->max_snap = max_snap;
    R->max_str = size_t(max_str);
    R->region_ops = region_ops ? region_ops : max_ops;
    // The whole stream's room at once (untouched pages cost nothing): growing it
    // copied it, and the copy doubled the peak.
    R->w.reserve(size_t(max_words) + (size_t(max_words) >> 4) + (size_t(1) << 20));
    R->on = true;
    E->recon = R;
    rove_envrecon_runs++;
    rove_envrecon_on = true;
}

// envdeep: trace "deep" spills its stream (full chunks of `chunk_words` go to `spill`, which
// writes them to disk), skips loops that repeat in regions past `skip_after` recorded ops, starts
// a new window every `window_ops` traced ops and traces a cut function again on later calls.
extern "C" void rove_envlog_recon_deep(lua_State* L, ReconSpillFn spill, void* ctx, uint64_t chunk_words, uint64_t skip_after, uint64_t window_ops)
{
    RoveEnvlog* E = L->global->rovepins;
    if (!E || !E->recon)
        return;
    RoveRecon* R = E->recon;
    R->retrace = true;
    R->skip_after = skip_after;
    R->window_ops = window_ops;
    R->next_window = window_ops;
    if (spill && chunk_words)
    {
        R->spill = spill;
        R->spill_ctx = ctx;
        R->chunk_words = size_t(chunk_words);
        R->w.release();
        R->w.reserve(R->chunk_words + (size_t(1) << 16));
    }
}

struct RoveReconDeepOut
{
    uint64_t skipped; // ops run in skipped loops
    uint32_t skips;
    uint32_t retraced;
    uint32_t windows;
    uint64_t spilled; // words handed over
    uint64_t rolled;  // of them, words of regions taken back in place
};

extern "C" void rove_envlog_recon_deep_stats(lua_State* L, RoveReconDeepOut* out)
{
    memset(out, 0, sizeof(*out));
    RoveEnvlog* E = L->global->rovepins;
    if (!E || !E->recon)
        return;
    RoveRecon* R = E->recon;
    out->skipped = R->skipped;
    out->skips = R->skips;
    out->retraced = R->retraced;
    out->windows = R->windows;
    out->spilled = R->spilled;
    out->rolled = R->rolled_words;
}

struct RoveReconOut
{
    const uint64_t* w;
    size_t n;
    uint64_t ops; // traced
    uint8_t cut;
    uint64_t seen;    // ops the script ran while the trace was on
    uint32_t regions; // started
    uint32_t rcut;    // stopped alone
};

// Stops recording and appends the proto records; the stream stays valid
// until rove_envlog_recon_free (or the run's end).
extern "C" void rove_envlog_recon_take(lua_State* L, RoveReconOut* out)
{
    memset(out, 0, sizeof(*out));
    RoveEnvlog* E = L->global->rovepins;
    if (!E || !E->recon)
        return;
    RoveRecon* R = E->recon;
    bool was_on = R->on;
    if (was_on)
    {
        // Strings named from here on are interned again (fresh ids).
        R->on = false;
        if (--rove_envrecon_runs <= 0)
        {
            rove_envrecon_runs = 0;
            rove_envrecon_on = false;
        }
    }
    R->strs.clear();
    R->str_used = 0;
    R->max_str = 1 << 20;
    for (size_t i = R->protos_done; i < R->plist.size(); i++)
        recon_emit_proto(R, R->plist[i], uint32_t(i + 1), false);
    R->protos_done = R->plist.size();
    if (R->spill)
        recon_handoff(R); // all of it is on the Rust side now
    out->w = R->w.data();
    out->n = R->w.size();
    out->ops = R->traced;
    out->cut = R->cut ? 1 : 0;
    out->seen = R->ops;
    out->regions = uint32_t(R->regions.size());
    out->rcut = R->rcut;
}

static void recon_free(RoveEnvlog* E)
{
    if (!E->recon)
        return;
    if (E->recon->on && --rove_envrecon_runs <= 0)
    {
        rove_envrecon_runs = 0;
        rove_envrecon_on = false;
    }
    delete E->recon;
    E->recon = nullptr;
}

extern "C" void rove_envlog_recon_free(lua_State* L)
{
    RoveEnvlog* E = L->global->rovepins;
    if (E)
        recon_free(E);
}
