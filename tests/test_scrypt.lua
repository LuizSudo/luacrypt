-- Testes basicos do scrypt
-- Usando parametros reduzidos pq scrypt e lento em Lua puro

local scrypt = require("src.scrypt.scrypt")
local bytes = require("src.utils.bytes")

print("Testando scrypt...")

-- Teste bem simples com parametros baixos
-- N = 4, r = 1, p = 1 (N precisa ser potencia de 2)
local password = "password"
local salt = "NaCl"

-- So testa se roda sem erro e retorna algo de tamanho certo
local dk = scrypt.scrypt(password, salt, 4, 1, 1, 32)
assert(#dk == 32, "scrypt: tamanho errado, esperado 32, obtido " .. #dk)
print("  scrypt rodou, retornou " .. #dk .. " bytes: " .. bytes.to_hex(dk):sub(1, 16) .. "...")

-- Teste com parametros um pouco maiores
local dk2 = scrypt.scrypt(password, salt, 8, 1, 1, 64)
assert(#dk2 == 64, "scrypt: tamanho errado, esperado 64")
print("  scrypt (N=8, dkLen=64) rodou, retornou " .. #dk2 .. " bytes")

print("scrypt: testes basicos passaram!")
