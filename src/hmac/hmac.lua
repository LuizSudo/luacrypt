-- HMAC implementation (RFC 2104)
-- Suporta qualquer funcao hash que receba string e retorne bytes
-- Tem helpers direto pra SHA-256 e SHA-512
--
-- TODO: nao esquecer de testar com chaves maiores que o block size

local xor = require("src.utils.xor")
local bytes = require("src.utils.bytes")
local sha256 = require("src.sha.sha256")
local sha512 = require("src.sha.sha512")

local hmac = {}

-- Cria um novo contexto HMAC
-- @param key: chave (string)
-- @param hash_func: funcao que recebe string e retorna hash em bytes
-- @param block_size: tamanho do bloco do hash (ex: 64 pra SHA-256, 128 pra SHA-512)
function hmac.new(key, hash_func, block_size)
  -- Se a chave for maior que o block size, faz hash dela primeiro
  -- (RFC 2104 secao 2)
  if #key > block_size then
    key = hash_func(key)
  end

  -- Faz padding da chave ate o block size
  local k = bytes.pad(key, block_size, 0)

  -- Calcula ipad e opad
  local ipad_bytes = string.rep(string.char(0x36), block_size)
  local opad_bytes = string.rep(string.char(0x5c), block_size)

  local self = {
    _ipad_key = bytes.xor(k, ipad_bytes),
    _opad_key = bytes.xor(k, opad_bytes),
    hash_func = hash_func,

    -- HMAC(K, m) = H((K' xor opad) || H((K' xor ipad) || m))
    digest = function(ctx, message)
      local inner_hash = ctx.hash_func(ctx._ipad_key .. message)
      return ctx.hash_func(ctx._opad_key .. inner_hash)
    end,

    hexdigest = function(ctx, message)
      return bytes.to_hex(ctx:digest(message))
    end,
  }

  return self
end

-- ============================================================
-- Funcoes de conveniencia
-- ============================================================

function hmac.hmac_sha256_bytes(key, message)
  local ctx = hmac.new(key, sha256.sha256_bytes, 64)
  return ctx:digest(message)
end

function hmac.hmac_sha256(key, message)
  return bytes.to_hex(hmac.hmac_sha256_bytes(key, message))
end

function hmac.hmac_sha512_bytes(key, message)
  local ctx = hmac.new(key, sha512.sha512_bytes, 128)
  return ctx:digest(message)
end

function hmac.hmac_sha512(key, message)
  return bytes.to_hex(hmac.hmac_sha512_bytes(key, message))
end

return hmac
