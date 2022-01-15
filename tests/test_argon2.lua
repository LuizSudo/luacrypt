-- Testes basicos do Argon2
-- Usando parametros reduzidos pq e lento em Lua puro

local argon2 = require("src.argon2.argon2")
local bytes = require("src.utils.bytes")

print("Testando Argon2...")

-- Teste simples do Argon2i
local pwd = "password"
local salt = "somesalt"
local dkLen = 32

  -- Parametros minimos validos (m_cost >= 8 * p)
  local dk = argon2.argon2i(1, 8, 1, pwd, salt, dkLen)
assert(type(dk) == "string", "argon2i: retorno nao e string")
print("  Argon2i rodou, retornou " .. #dk .. " bytes: " .. bytes.to_hex(dk):sub(1, 16) .. "...")

  -- Teste do Argon2d
  local dk2 = argon2.argon2d(1, 8, 1, pwd, salt, dkLen)
assert(type(dk2) == "string", "argon2d: retorno nao e string")
print("  Argon2d rodou, retornou " .. #dk2 .. " bytes")

  -- Teste do Argon2id
  local dk3 = argon2.argon2id(1, 8, 1, pwd, salt, dkLen)
assert(type(dk3) == "string", "argon2id: retorno nao e string")
print("  Argon2id rodou, retornou " .. #dk3 .. " bytes")

print("Argon2: testes basicos passaram!")
