local s = [==[multi =] level long string]==]
local n1 = 0xffffffffffffffffffff
local n2 = 1e9999
local n3 = 0x1p4
local n4 = 1_000_000
local n5 = .5 + 5.
local s2 = "\x41\65\065\u{42}\z"
local v <const> = 1
local c <close> = setmetatable({}, {__close=function() end})
goto done
::done::
print(s, n1, n2, n3, n4, n5, v)
