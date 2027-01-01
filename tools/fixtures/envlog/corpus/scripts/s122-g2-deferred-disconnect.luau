-- envteam2 G2 (1 Jan, E2 #4): a deferred handler disconnected before its turn never ran: the log says so.
local fired = {}
local be = Instance.new("BindableEvent")
local conn = be.Event:Connect(function(a) table.insert(fired, a); print("G2D_XX handler ran", a) end)
be:Fire("x")
conn:Disconnect()
task.wait()
print("G2D_01 fired", #fired)
