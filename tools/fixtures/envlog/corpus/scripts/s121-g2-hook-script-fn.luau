-- envteam2 G2 (1 Jan, E2 #6): hookfunction on the script's own function: it stays the script's function
-- (not "a game function"), called through the hook.
local function target(x) return x + 1 end
local old
old = hookfunction(target, function(x) return old(x) * 100 end)
print("G2S_01 hookfn", target(1), old(1))
