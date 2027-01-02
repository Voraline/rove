-- envteam2 G2 (1 Jan, E2 #24): class inheritance (setmetatable on an object that already has one):
-- the .lua renders (no "could not render") and keeps the method's print.
local Animal = {}
Animal.__index = Animal
function Animal.new(name, sound) local self = setmetatable({}, Animal); self.name = name; self.sound = sound; return self end
function Animal:speak() print("G2C_01", self.name, "says", self.sound) end
local Dog = setmetatable({}, {__index = Animal})
Dog.__index = Dog
function Dog.new(name) local self = Animal.new(name, "woof"); return setmetatable(self, Dog) end
function Dog:fetch(item) print("G2C_02 fetch", self.name, item); return item .. "!" end
local d = Dog.new("rex"); d:speak()
print("G2C_03 fetched", d:fetch("ball"), getmetatable(d) == Dog)
