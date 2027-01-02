-- envteam2 G2 (1 Jan, E2 #7): a newcclosure-wrapped __index hook: its body is the wrapped function's, each run
-- replays for its own read (the spoofed one returns its value without calling the original), the rest pass on.
local folder = Instance.new("Folder", workspace)
folder.Name = "G2IFolder"
local p2 = Instance.new("Part", folder)
p2.Name = "P2"
local oldidx
oldidx = hookmetamethod(game, "__index", newcclosure(function(self, k)
	if self == p2 and k == "Name" then return "SPOOFED" end
	return oldidx(self, k)
end))
print("G2I_01 index", p2.Name, folder.Name)
local be = Instance.new("BindableEvent")
local got = 0
be.Event:Connect(function(n) got = got + n end)
be:Fire(5)
task.wait()
print("G2I_02 fired", got)
