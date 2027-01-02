-- envteam2 G2 (1 Jan, E2 #3): a __namecall hook's runs replay one per call: the blocked FireServer returns
-- nothing, every other namecall passes to the original (the hook stays installed for the rest of the script).
local re = Instance.new("RemoteEvent", game:GetService("ReplicatedStorage"))
re.Name = "G2Remote"
local folder = Instance.new("Folder", workspace)
folder.Name = "G2Folder"
local calls = {}
local oldnc
oldnc = hookmetamethod(game, "__namecall", function(self, ...)
	local m = getnamecallmethod()
	if m == "FireServer" and self == re then
		table.insert(calls, "blocked:" .. tostring((...)))
		return nil
	end
	return oldnc(self, ...)
end)
re:FireServer("hooked-arg")
print("G2N_01 namecall", table.concat(calls, ","), game:GetService("Workspace") == workspace)
local HttpService = game:GetService("HttpService")
print("G2N_02 json", HttpService:JSONEncode({a = 1}))
folder:SetAttribute("Coins", 50)
print("G2N_03 attr", folder:GetAttribute("Coins"))
local cs = game:GetService("CollectionService")
cs:AddTag(folder, "G2Tag")
print("G2N_04 tag", cs:HasTag(folder, "G2Tag"))
