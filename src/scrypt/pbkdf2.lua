-- PBKDF2 (RFC 2898)
-- Implementacao basica, usada internamente pelo scrypt
-- Mas pode ser usado separado se quiser

local bytes = require("src.utils.bytes")
local hmac_mod = require("src.hmac.hmac")

local pbkdf2 = {}

-- Converte inteiro pra 4 bytes em big endian
-- Usado pra codificar o block index no salt
local function int_to_be(i)
  local bitwise = require("src.utils.bitwise")
  return string.char(
    bitwise.band(bitwise.rshift(i, 24), 0xFF),
    bitwise.band(bitwise.rshift(i, 16), 0xFF),
    bitwise.band(bitwise.rshift(i, 8), 0xFF),
    bitwise.band(i, 0xFF)
  )
end

-- XOR byte a byte entre duas strings
local function xor_str(a, b)
  assert(#a == #b, "xor_str: strings de tamanhos diferentes")
  local bitwise = require("src.utils.bitwise")
  local t = {}
  for i = 1, #a do
    t[i] = string.char(bitwise.bxor(string.byte(a, i), string.byte(b, i)))
  end
  return table.concat(t)
end

-- Deriva uma chave usando PBKDF2-HMAC
-- @param password: senha (string)
-- @param salt: salt (string)
-- @param iterations: numero de iteracoes (> 0)
-- @param dkLen: comprimento desejado da chave em bytes
-- @param hash_func: funcao hash que aceita string e retorna raw bytes
-- @param block_size: tamanho do bloco interno do hash (64 pra SHA-256, 128 pra SHA-512)
-- @return chave derivada como string de bytes
function pbkdf2.derive(password, salt, iterations, dkLen, hash_func, block_size)
  assert(iterations > 0, "iterations precisa ser positivo")
  assert(dkLen > 0, "dkLen precisa ser positivo")

  -- Tamanho da saida da funcao hash (hLen)
  local h_len = #hash_func("test")

  -- Quantos blocos T_i precisamos gerar
  local num_blocks = math.ceil(dkLen / h_len)
  local result = {}

  -- Cria o contexto HMAC uma vez, reusa pra todos os blocos
  -- TODO: sera que isso ta certo? acho que sim, a chave nao muda
  local hmac_ctx = hmac_mod.new(password, hash_func, block_size)

  for block = 1, num_blocks do
    -- U_1 = PRF(password, salt || INT_32_BE(block))
    local u = hmac_ctx:digest(salt .. int_to_be(block))
    local t_block = u

    -- U_j = PRF(password, U_{j-1})
    for j = 2, iterations do
      u = hmac_ctx:digest(u)
      t_block = xor_str(t_block, u)
    end

    result[block] = t_block
  end

  -- Junta tudo e trunca pro tamanho desejado
  local derived = table.concat(result)
  return string.sub(derived, 1, dkLen)
end

-- print("[debug] pbkdf2.lua loaded ok")

-- Conveniencia: PBKDF2-HMAC-SHA256
function pbkdf2.pbkdf2_sha256(password, salt, iterations, dkLen)
  local sha256 = require("src.sha.sha256")
  return pbkdf2.derive(password, salt, iterations, dkLen, sha256.sha256_bytes, 64)
end

-- Conveniencia: PBKDF2-HMAC-SHA512
function pbkdf2.pbkdf2_sha512(password, salt, iterations, dkLen)
  local sha512 = require("src.sha.sha512")
  return pbkdf2.derive(password, salt, iterations, dkLen, sha512.sha512_bytes, 128)
end

return pbkdf2
