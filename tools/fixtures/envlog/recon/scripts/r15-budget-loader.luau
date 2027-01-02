-- envrecon r15 (envbudget, 31 Dec): the owner's 11,982,989-op case in small. A LuaAuth-shaped loader
-- first unpacks a payload in ONE long call (an adaptive bit decoder, prob 1024 -> +-(prob >> 5), called
-- once per bit, ~150,000 times: several million ops), and only then does the script run its ciphers.
-- With one run-wide trace budget the loader used all of it and nothing after it was rebuilt; with
-- per-call budgets the loader is cut alone and RC4 + XTEA after it are rebuilt and verified.
local seed = 0x1234567
local function nextbyte()
	seed = (seed * 1103515245 + 12345) % 2147483648
	return bit32.rshift(seed, 16) % 256
end
local packed = {}
for i = 1, 20000 do packed[i] = nextbyte() end

local range, code, pos = 0xFFFFFFFF, 0, 1
local probs = {}
for i = 1, 768 do probs[i] = 1024 end
local function bit(p)
	local bound = bit32.rshift(range, 11) * probs[p]
	local b
	if code < bound then
		range = bound
		probs[p] = probs[p] + bit32.rshift(2048 - probs[p], 5)
		b = 0
	else
		range = range - bound
		code = code - bound
		probs[p] = probs[p] - bit32.rshift(probs[p], 5)
		b = 1
	end
	if range < 0x1000000 then
		range = bit32.lshift(range, 8) % 4294967296
		code = (bit32.lshift(code, 8) + (packed[pos] or 0)) % 4294967296
		pos = pos % #packed + 1
	end
	return b
end
local function unpack(n)
	for i = 1, 4 do code = (bit32.lshift(code, 8) + packed[i]) % 4294967296 end
	pos = 5
	local out, prev = {}, 0
	for i = 1, n do
		local sym = 1
		while sym < 256 do sym = sym * 2 + bit(prev * 3 % 768 + 1 + sym % 3) end
		prev = sym - 256
		out[i] = prev
	end
	local h = 0
	for i = 1, n do h = (h * 31 + out[i]) % 4294967296 end
	return h
end
print("RECON_R15_LOADER", string.format("%08x", unpack(19000)))

local function rc4(key, data)
	local S = {}
	for i = 0, 255 do S[i] = i end
	local j = 0
	for i = 0, 255 do
		j = (j + S[i] + string.byte(key, i % #key + 1)) % 256
		S[i], S[j] = S[j], S[i]
	end
	local i = 0
	j = 0
	local out = {}
	for n = 1, #data do
		i = (i + 1) % 256
		j = (j + S[i]) % 256
		S[i], S[j] = S[j], S[i]
		local K = S[(S[i] + S[j]) % 256]
		out[n] = string.char(bit32.bxor(string.byte(data, n), K))
	end
	return table.concat(out)
end
local function hex(s) return (s:gsub(".", function(c) return string.format("%02X", string.byte(c)) end)) end
print("RECON_R15", hex(rc4("Key", "Plaintext")))
print("RECON_R15_B", hex(rc4("R0veSecretKey", "token=abc123;session=xyz")))

local K = {0xDEADBEEF, 0x01234567, 0x0BADF00D, 0xCAFEBABE}
local function xtea(v0, v1)
	local sum, delta = 0, 0x9E3779B9
	for i = 1, 32 do
		v0 = (v0 + bit32.bxor(bit32.bxor(bit32.lshift(v1, 4), bit32.rshift(v1, 5)) + v1, sum + K[bit32.band(sum, 3) + 1])) % 4294967296
		sum = (sum + delta) % 4294967296
		v1 = (v1 + bit32.bxor(bit32.bxor(bit32.lshift(v0, 4), bit32.rshift(v0, 5)) + v0, sum + K[bit32.band(bit32.rshift(sum, 11), 3) + 1])) % 4294967296
	end
	return v0, v1
end
local a, b = xtea(0x41424344, 0x45464748)
print("RECON_R15_X", string.format("%08x %08x", a, b))
local c, d = xtea(1, 2)
print("RECON_R15_XB", string.format("%08x %08x", c, d))
