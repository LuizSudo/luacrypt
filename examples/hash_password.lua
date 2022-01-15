-- Exemplo: hash de senha com Argon2i
-- Uso: lua examples/hash_password.lua

local luacrypt = require("luacrypt")
local bytes = luacrypt.utils.bytes

print("=== Hash de senha com Argon2i ===")
print()

print("Digite a senha: ")
local senha = io.read()

-- Gera um salt (aqui usamos um fixo pra exemplo, em producao
-- cada senha tem que ter um salt unico!)
local salt = "somesalt12345678"  -- pelo menos 8 bytes

print()
print("Calculando hash (parametros reduzidos pra nao demorar)...")

-- Parametros bem baixos pq Argon2 em Lua puro e lento
local hash = luacrypt.argon2.argon2i_hex(2, 8, 1, senha, salt, 32)

print()
print("Senha: " .. senha)
print("Salt:  " .. salt)
print("Hash:  " .. hash)
print()
print("AVISO: parametros muito baixos pra ser seguro!")
print("Em producao, use t_cost >= 3, m_cost >= 65536")
