-- envteam2 G2 (1 Jan, E2 #10): the hook's call of the original hookfunction returned is that original,
-- bound where hookfunction returned it; replaying must not call the hooked print (it would recurse forever).
local oldprint
oldprint = hookfunction(print, function(...)
	return oldprint("[hooked]", ...)
end)
print("G2H_01 via hooked print")
hookfunction(print, oldprint)
print("G2H_02 print restored")
