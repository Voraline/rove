-- envteam2 G2 (1 Jan, E2 #12): a metatable changed through getrawmetatable + a direct field write is in the log
-- (the write, and the read that saved the old metamethod), on the metatable's binding.
local t = setmetatable({}, {__index = function(_, k) return "orig:" .. k end})
local mt = getrawmetatable(t)
local oldi = mt.__index
setreadonly(mt, false)
mt.__index = function(s, k) if k == "secret" then return "SPY" end return oldi(s, k) end
print("G2M_01 rawmt", t.secret, t.other)
local gmt = getrawmetatable(game)
local oldnc = gmt.__namecall
setreadonly(gmt, false)
gmt.__namecall = newcclosure(function(self, ...)
	return oldnc(self, ...)
end)
setreadonly(gmt, true)
print("G2M_02", game:GetService("Workspace") == workspace)
