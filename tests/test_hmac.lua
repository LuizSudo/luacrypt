-- Testes do HMAC
-- Baseado nos vetores de teste do RFC 4231

local hmac = require("src.hmac.hmac")
local bytes = require("src.utils.bytes")

-- Test vectors do RFC 4231 (HMAC-SHA256)
-- So o primeiro caso (key = 20 bytes de 0x0b, data = "Hi There")

local key1 = string.rep(string.char(0x0b), 20)
local data1 = "Hi There"
local expected1 = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"

local result1 = hmac.hmac_sha256(key1, data1)
assert(result1 == expected1, "HMAC-SHA256 teste 1 falhou: " .. result1 .. " != " .. expected1)
print("  HMAC-SHA256 teste 1: OK")

-- Teste 2: "what do ya want for nothing?" com chave "Jefe"
local key2 = "Jefe"
local data2 = "what do ya want for nothing?"
local expected2 = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"

local result2 = hmac.hmac_sha256(key2, data2)
assert(result2 == expected2, "HMAC-SHA256 teste 2 falhou")
print("  HMAC-SHA256 teste 2: OK")

-- Teste 3: key = 20 bytes de 0xaa, data = 50 bytes de 0xdd
local key3 = string.rep(string.char(0xaa), 20)
local data3 = string.rep(string.char(0xdd), 50)
local expected3 = "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"

local result3 = hmac.hmac_sha256(key3, data3)
assert(result3 == expected3, "HMAC-SHA256 teste 3 falhou")
print("  HMAC-SHA256 teste 3: OK")

-- HMAC-SHA512
local key4 = string.rep(string.char(0x0b), 20)
local data4 = "Hi There"
local expected4 = "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"

local result4 = hmac.hmac_sha512(key4, data4)
assert(result4 == expected4, "HMAC-SHA512 teste 1 falhou")
print("  HMAC-SHA512 teste 1: OK")

print("HMAC: todos os testes passaram!")
