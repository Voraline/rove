# envrecon corpus: reconstruction of encryption algorithms from the trace

Scripts (`scripts/`), each in up to four forms:

- `rNN-name.luau` plain; `-1l` one line (gen/obf.py oneline); `-vm` the source XOR-encrypted in a
  buffer and loadstring'd, builtins through tables (gen/obf.py vm);
- `r-name-mkvm.luau` (Feistel, XOR, RC4, TEA, LCG): compiled by gen/mkvm2.py (envfix3's mkvm.py plus
  sub/mul/mod/idiv/o[r]/o[r]=v/#/{}/< ops) from gen/prog_*.py: every script function is a closure of ONE
  interpreter proto, registers live in tables, constants are XOR-decoded at start (Luraph's shape).

`expected.json`: what the log's reconstruction must say per variant (verify / no_verify, structure and
algorithm substrings). r09 is the negative test (a branch seen only one way must never be "verified").
`feistel-recon.luau` / `rc4-recon.luau`: hand-written mocks of the emitted reconstruction; both run in
the worker and reproduce the recorded outputs.

Run: `gen/runall.sh <worker> <outdir> scripts/*.luau` (uses ~/relcheck/envfix3/repro/run.py), then
`gen/check.py expected.json <outdir>`: every variant's reconstruction against expected.json (verified or
not, the structure / algorithm substrings, the checked Feistel inverse). The unit test
`rust_host::envlog::recon::tests::recon_files` (ROVE_RECON_FILES=a:b ROVE_RECON_OUT=dir) writes
`<script>.recon` + `<script>.lua` that check.py reads the same way.
`gen/gencheck.py <outdir>` (review, 31 Dec): runs every reconstructed block standalone in a plain
`luau` (ROVE_LUAU), then on fresh inputs it never saw, against the original script's function on the
same inputs (math.random patched to the recorded draws); a verified block that does not generalise
fails it. r11-r14 (ARX with rotates, a 16-round Feistel incl. its mkvm form, an xorshift32
keystream, a shuffled substitution table) were written by the review without looking at the lifter.
`r15-budget-loader` (envbudget, 31 Dec): the owner's 11,982,989-op LuaAuth run in small: a loader unpacks a
payload in one call of several million ops (an adaptive bit decoder called ~150,000 times) before RC4 and
XTEA run. Under one run-wide trace budget nothing after the loader was rebuilt; with per-call budgets the
loader is cut alone (the log says so) and both ciphers are rebuilt and verified in all three forms.
Baseline (crypto build efee5bda5): every variant prints the same outputs as its plain form.
`<name>-PVmify.luau` / `<name>-PMedium.luau` (envdeep, 1 Jan): the plain scripts r00-r13 built by the open-source
Prometheus obfuscator (MIT) with its `Vmify` and `Medium` presets: one interpreter VM around the whole script,
every function a closure of it (the generic VM case; nothing in the lifter knows Prometheus). expected.json
variants `pvmify` / `pmedium` hold what trace deep's reconstruction reaches on them (unit test recon_files with
ROVE_RECON_EXTRA='{"trace":"deep"}' ROVE_RECON_MS=60000): 17 of 26 rebuild a verified function (the plain
form's algorithm named in 7). A normal trace rebuilds 2-4 of them (descend-on-reject and the vmflow retry are
deep only).
`r16-chacha20`, `r17-sha256-hmac`, `r18-md5`, `r19-crc32`, `r20-xxtea` (G3, 1 Jan): envcrypto's c04 c05 c06 c07 c09 in the
plain, one line and vm forms. Each is named (ChaCha20 by its "expand 32-byte k" words or its quarter round, SHA-256 by K /
the initial hash, HMAC by its pads or the nested hash call, MD5 by its sine table, CRC-32 by the reflected polynomial or
its table, XXTEA by the delta with its MX shifts). What is verified generalises (gencheck.py); a block whose loop over
the data is written out (SHA-256/MD5 over one recorded block, XXTEA's rounds, ChaCha20's blocks, CRC-32's per-byte
index table) is partial. expected.json `verified_fns` / `partial_fns` pin that per block.
