-- envteam2 G2 (1 Jan, E2 #18): handlers run by fireclickdetector / firetouchinterest with no logged calls say
-- how many runs there were and which the env logger simulated, not "ran 1 more time with the same calls".
local p = Instance.new("Part", workspace)
local cd = Instance.new("ClickDetector", p)
local hit = 0
cd.MouseClick:Connect(function() hit += 1 end)
fireclickdetector(cd)
task.wait()
print("G2F_01 clicks", hit >= 1)
