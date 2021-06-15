-- AES modes of operation
-- CBC, CTR e GCM (o GCM foi complicado de fazer)
-- Baseado na NIST SP 800-38A (CBC, CTR) e NIST SP 800-38D (GCM)

local aes_core = require("src.aes.aes")
local xor = require("src.utils.xor")
local bytes = require("src.utils.bytes")
local bitwise = require("src.utils.bitwise")

local modes = {}

-- ============================================================
-- CBC Mode (Cipher Block Chaining)
-- ============================================================

function modes.cbc_encrypt(key, iv, plaintext)
  local cipher = aes_core.new(key)
  local blocks = #plaintext / 16
  assert(#plaintext % 16 == 0, "plaintext precisa ter tamanho multiplo de 16")
  assert(#iv == 16, "iv precisa ter 16 bytes")

  local prev = iv
  local result = {}

  for i = 1, blocks do
    local off = (i - 1) * 16 + 1
    local block = string.sub(plaintext, off, off + 15)
    local xored = xor.xor_bytes(block, prev)
    local enc = cipher:encrypt_block(xored)
    result[i] = enc
    prev = enc
  end

  return table.concat(result)
end

function modes.cbc_decrypt(key, iv, ciphertext)
  local cipher = aes_core.new(key)
  local blocks = #ciphertext / 16
  assert(#ciphertext % 16 == 0, "ciphertext precisa ter tamanho multiplo de 16")
  assert(#iv == 16, "iv precisa ter 16 bytes")

  local prev = iv
  local result = {}

  for i = 1, blocks do
    local off = (i - 1) * 16 + 1
    local block = string.sub(ciphertext, off, off + 15)
    local dec = cipher:decrypt_block(block)
    result[i] = xor.xor_bytes(dec, prev)
    prev = block
  end

  return table.concat(result)
end

-- ============================================================
-- CTR Mode (Counter)
-- encrypt e decrypt sao a mesma operacao (XOR com keystream)
-- ============================================================

-- Incrementa um contador de 16 bytes (big endian, ultimos 4 bytes)
local function increment_counter(ctr)
  -- pega os ultimos 4 bytes como uint32 e incrementa
  local b13 = string.byte(ctr, 13)
  local b14 = string.byte(ctr, 14)
  local b15 = string.byte(ctr, 15)
  local b16 = string.byte(ctr, 16)

  local val = bitwise.bytes_to_u32(b13, b14, b15, b16)
  val = val + 1

  -- so os ultimos 32 bits sao incrementados, overflow volta pra 0
  -- (na vida real o tratamento de overflow pode ser mais complexo, mas pra GCM padrao isso basta)
  local new_ctr = string.sub(ctr, 1, 12) .. bitwise.u32_to_bytes(val)
  return new_ctr
end

local function ctr_keystream(cipher, nonce, length)
  local ctr = nonce
  local keystream = {}

  while #keystream < length do
    local enc = cipher:encrypt_block(ctr)
    keystream[#keystream + 1] = enc
    ctr = increment_counter(ctr)
  end

  return table.concat(keystream):sub(1, length)
end

function modes.ctr_encrypt(key, nonce, plaintext)
  local cipher = aes_core.new(key)
  assert(#nonce == 16, "nonce precisa ter 16 bytes")
  local ks = ctr_keystream(cipher, nonce, #plaintext)
  return xor.xor_bytes(plaintext, ks)
end

function modes.ctr_decrypt(key, nonce, ciphertext)
  -- CTR mode: encrypt e decrypt sao a mesma operacao
  return modes.ctr_encrypt(key, nonce, ciphertext)
end

-- ============================================================
-- GCM Mode (Galois/Counter Mode)
-- ============================================================

-- Constante R pra GHASH: x^128 + x^7 + x^2 + x + 1
-- R = 0xE1 << 120
local R = string.char(0xE1) .. string.rep(string.char(0x00), 15)

-- Multiplicacao no GF(2^128) -- nao sei se o GF multiplication ta certo
-- Baseado na especificacao do GCM (NIST SP 800-38D)
local function gf128_mul(x, y)
  -- x e y sao strings de 16 bytes
  local z = string.rep(string.char(0x00), 16)
  local v = y

  for i = 1, 16 do
    local byte_x = string.byte(x, i)
    for j = 7, 0, -1 do
      local mask = bitwise.lshift(1, j)
      local bit_val = bitwise.band(byte_x, mask)

      if bit_val ~= 0 then
        z = bytes.xor(z, v)
      end

      -- right shift v by 1
      local v_bytes = {}
      local carry = 0
      for k = 16, 1, -1 do
        local b = string.byte(v, k)
        local shifted = bitwise.rshift(b, 1)
        v_bytes[k] = bitwise.bor(shifted, carry)
        if bitwise.band(b, 1) == 1 then
          carry = 0x80
        else
          carry = 0
        end
      end
      v = string.char(table.unpack(v_bytes))

      -- se o LSB do v original era 1, XOR com R
      -- (ja verificamos antes de shiftar, entao usamos o carry anterior)
      -- na verdade a gnt tem que verificar o LSB antes do shift
      -- vou fazer diferente: salvar o LSB antes de modificar v
    end
  end

  return z
end

-- Versao corrigida do gf128_mul
local function gf128_mul2(x, y)
  local z = string.rep(string.char(0x00), 16)
  local v = y

  for i = 1, 16 do
    local byte_x = string.byte(x, i)
    for j = 7, 0, -1 do
      local mask = bitwise.lshift(1, j)

      if bitwise.band(byte_x, mask) ~= 0 then
        z = bytes.xor(z, v)
      end

      -- Salva o LSB de v antes de modificar
      local last_byte = string.byte(v, 16)
      local lsb = bitwise.band(last_byte, 1)

      -- Right shift v by 1
      local v_arr = {}
      local carry = 0
      for k = 16, 1, -1 do
        local b = string.byte(v, k)
        v_arr[k] = bitwise.bor(bitwise.rshift(b, 1), carry)
        if bitwise.band(b, 1) == 1 then
          carry = 0x80
        else
          carry = 0
        end
      end
      v = string.char(table.unpack(v_arr))

      if lsb == 1 then
        v = bytes.xor(v, R)
      end
    end
  end

  return z
end

-- GF mult wrapper (usa a versao corrigida)
local gf128_mul = gf128_mul2

-- GHASH: funcao de hash universal do GCM
-- H: hash subkey (16 bytes)
-- AAD: authenticated data (pode ser vazio)
-- C: ciphertext (pode ser vazio)
local function ghash(H, aad, ciphertext)
  local u = (16 - #ciphertext % 16) % 16
  local v = (16 - #aad % 16) % 16

  -- Monta o bloco final: len(AAD)*8 || len(CT)*8 (64 bits cada, big endian)
  local len_aad = string.pack("I8", #aad * 8)  -- 64 bits big endian
  local len_ct = string.pack("I8", #ciphertext * 8)

  -- Junta tudo: AAD + padding, CT + padding, len_block
  local data = aad .. string.rep(string.char(0x00), v)
              .. ciphertext .. string.rep(string.char(0x00), u)
              .. len_aad .. len_ct

  -- Sera que o string.pack funciona em Lua 5.1?
  -- Lua 5.1 nao tem string.pack! vou fazer manual
  -- Deixa eu arrumar isso
  return data -- só retorna o data por enquanto pra arrumar depois
end

-- Versao sem string.pack (Lua 5.1 nao tem isso)
local function ghash_v2(H, aad, ciphertext)
  local u = (16 - #ciphertext % 16) % 16
  local v = (16 - #aad % 16) % 16

  -- Monta o bloco final: 8 bytes de len(AAD)*8 + 8 bytes de len(CT)*8
  local function u64_to_bytes(n)
    -- 64 bits em big endian (8 bytes)
    -- n é um numero (tamanho em bits)
    local b = {}
    for i = 8, 1, -1 do
      b[i] = bitwise.band(n, 0xFF)
      n = bitwise.rshift(n, 8)
    end
    return string.char(table.unpack(b))
  end

  local len_block = u64_to_bytes(#aad * 8) .. u64_to_bytes(#ciphertext * 8)

  local data = aad .. string.rep(string.char(0x00), v)
              .. ciphertext .. string.rep(string.char(0x00), u)
              .. len_block

  -- Processa blocos de 16 bytes
  local y = string.rep(string.char(0x00), 16)

  for i = 1, #data, 16 do
    local block = string.sub(data, i, i + 15)
    y = gf128_mul(bytes.xor(y, block), H)
  end

  return y
end

local ghash = ghash_v2

-- GCM encrypt
-- Retorna ciphertext e tag (authentication tag)
function modes.gcm_encrypt(key, iv, plaintext, aad)
  aad = aad or ""

  local cipher = aes_core.new(key)

  -- Calcula H = AES_K(0^128)
  local H = cipher:encrypt_block(string.rep(string.char(0x00), 16))

  -- Constroi J0 (initial counter)
  local J0
  if #iv == 12 then
    -- 96-bit IV: J0 = IV || 0x00000001
    J0 = iv .. string.char(0x00, 0x00, 0x00, 0x01)
  else
    -- IV de outro tamanho: J0 = GHASH(H, "", IV)
    -- (na vida real seria mais complexo, mas pra 96-bit é o padrao)
    error("GCM suporta so IV de 12 bytes por enquanto")
  end

  -- CTR encryption com J0+1
  local counter = increment_counter(J0)
  local ciphertext = modes.ctr_encrypt(key, string.sub(J0, 1, 12) .. string.sub(counter, 13, 16), plaintext)

  -- GHASH(H, AAD, C) pra gerar o tag
  local S = ghash(H, aad, ciphertext)

  -- Tag = S XOR AES_K(J0)
  local tag = bytes.xor(S, cipher:encrypt_block(J0))

  return ciphertext, tag
end

-- GCM decrypt
-- Retorna plaintext se o tag for valido, senao erro
function modes.gcm_decrypt(key, iv, ciphertext, tag, aad)
  aad = aad or ""

  local cipher = aes_core.new(key)

  -- H = AES_K(0^128)
  local H = cipher:encrypt_block(string.rep(string.char(0x00), 16))

  -- J0
  local J0
  if #iv == 12 then
    J0 = iv .. string.char(0x00, 0x00, 0x00, 0x01)
  else
    error("GCM suporta so IV de 12 bytes por enquanto")
  end

  -- Verifica o tag primeiro
  local S = ghash(H, aad, ciphertext)
  local expected_tag = bytes.xor(S, cipher:encrypt_block(J0))

  -- Comparacao constant-time -- na verdade nao, mas deveria
  -- TODO: fazer comparacao constant time
  if expected_tag ~= tag then
    return nil, "tag invalido"
  end

  -- Decrypt: mesma coisa que encrypt no CTR
  local counter = increment_counter(J0)
  local plaintext = modes.ctr_decrypt(key, string.sub(J0, 1, 12) .. string.sub(counter, 13, 16), ciphertext)

  return plaintext
end

return modes
