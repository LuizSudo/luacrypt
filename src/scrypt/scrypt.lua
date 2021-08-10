-- scrypt (RFC 7914)
-- Key derivation function que usa muita memoria de proposito
-- (memory-hard, pra dificultar ataque com GPU/ASIC)
--
-- Implementacao baseada no paper original e na reference em C
-- Nao ta 100% otimizada mas funciona (eu acho)
-- TODO: testar com vetores da RFC, nao sei se o BlockMix ta certo

local bytes = require("src.utils.bytes")
local bitwise = require("src.utils.bitwise")
local hmac_mod = require("src.hmac.hmac")
local pbkdf2_mod = require("src.scrypt.pbkdf2")
local sha256 = require("src.sha.sha256")

local scrypt = {}

-- print("[debug] scrypt.lua carregado, preparando Salsa20/8...")

--------------------------------------------------------------------------------
-- Salsa20/8 core (o core da funcao de mistura)
-- Baseado na especificacao do Salsa20 do Daniel J. Bernstein
-- Mas aqui so usamos 8 rounds (Salsa20/8)
--------------------------------------------------------------------------------

-- Soma 32 bits com wrap (modulo 2^32)
local function add32(x, y)
  return (x + y) % 0x100000000
end

-- Rotacao a esquerda de 32 bits
local function rotl32(x, n)
  local left = bitwise.lshift(x, n)
  local right = bitwise.rshift(x, 32 - n)
  -- mascara de 32 bits pro caso do fallback pure Lua
  -- senao numeros ficam enormes e quebra tudo
  left = left % 0x100000000
  return bitwise.bor(left, right)
end

-- Quarter-round do Salsa20
-- Modifica 4 palavras de 32 bits
local function quarter_round(y, a, b, c, d)
  y[a] = add32(y[a], y[b])
  y[d] = bitwise.bxor(y[d], y[a])
  y[d] = rotl32(y[d], 16)

  y[c] = add32(y[c], y[d])
  y[b] = bitwise.bxor(y[b], y[c])
  y[b] = rotl32(y[b], 12)

  y[a] = add32(y[a], y[b])
  y[d] = bitwise.bxor(y[d], y[a])
  y[d] = rotl32(y[d], 8)

  y[c] = add32(y[c], y[d])
  y[b] = bitwise.bxor(y[b], y[c])
  y[b] = rotl32(y[b], 7)
end

-- Salsa20/8: recebe 64 bytes, retorna 64 bytes misturados
-- Faz 4 double-rounds (column + row) = 8 rounds no total
-- Mas em vez de fazer double-round separado, aplicamos os 4 quarter-rounds
-- direto seguindo a definicao da Salsa20
local function salsa20_8(input)
  assert(#input == 64, "salsa20_8 precisa de 64 bytes de entrada")

  -- Le os 64 bytes como 16 little-endian u32
  local x = {}
  for i = 0, 15 do
    local off = i * 4 + 1
    x[i + 1] = bitwise.bytes_to_u32(
      string.byte(input, off + 3),  -- MSB
      string.byte(input, off + 2),
      string.byte(input, off + 1),
      string.byte(input, off)       -- LSB
    )
  end

  -- Copia o estado original pra somar depois
  local y = {}
  for i = 1, 16 do
    y[i] = x[i]
  end

  -- 4 double-rounds (cada um tem column + row)
  for _ = 1, 4 do
    -- Column round
    quarter_round(y, 1, 5, 9, 13)
    quarter_round(y, 6, 10, 14, 2)
    quarter_round(y, 11, 15, 3, 7)
    quarter_round(y, 16, 4, 8, 12)

    -- Row round
    quarter_round(y, 1, 2, 3, 4)
    quarter_round(y, 6, 7, 8, 5)
    quarter_round(y, 11, 12, 9, 10)
    quarter_round(y, 16, 13, 14, 15)
  end

  -- Soma x + y e converte pra bytes (little-endian)
  local out = {}
  for i = 1, 16 do
    local s = add32(x[i], y[i])
    local off = (i - 1) * 4 + 1
    out[off]     = string.char(bitwise.band(s, 0xFF))
    out[off + 1] = string.char(bitwise.band(bitwise.rshift(s, 8), 0xFF))
    out[off + 2] = string.char(bitwise.band(bitwise.rshift(s, 16), 0xFF))
    out[off + 3] = string.char(bitwise.band(bitwise.rshift(s, 24), 0xFF))
  end

  return table.concat(out)
end


--------------------------------------------------------------------------------
-- BlockMix (funcao de mistura que usa Salsa20/8)
-- Entrada: B (128 * r bytes)
-- Saida:   B' (128 * r bytes)
--------------------------------------------------------------------------------

local function blockmix(B, r)
  local block_size = 64 -- Salsa20 trabalha com 64 bytes

  -- X comeca como o ultimo bloco de 64 bytes de B (B_{2r-1})
  local X = string.sub(B, (2 * r - 1) * block_size + 1, 2 * r * block_size)

  -- Array pra guardar os resultados Y_i
  local Y = {}

  for i = 0, 2 * r - 1 do
    -- Pega o bloco B_i
    local B_i = string.sub(B, i * block_size + 1, (i + 1) * block_size)
    -- X = Salsa20/8(X xor B_i)
    X = salsa20_8(bytes.xor(X, B_i))
    Y[i + 1] = X
  end

  -- Intercala: Y_0, Y_2, ..., Y_{2r-2}, Y_1, Y_3, ..., Y_{2r-1}
  local out_parts = {}
  local idx = 1

  -- Evens (indices pares de Y)
  for i = 0, r - 1 do
    out_parts[idx] = Y[2 * i + 1]
    idx = idx + 1
  end
  -- Odds (indices impares de Y)
  for i = 0, r - 1 do
    out_parts[idx] = Y[2 * i + 2]
    idx = idx + 1
  end

  return table.concat(out_parts)
end


--------------------------------------------------------------------------------
-- ROMix (funcao que usa muita memoria)
-- Entrada: B (128 * r bytes), N (custo, potencia de 2)
-- Saida:   B' (128 * r bytes)
--------------------------------------------------------------------------------

local function romix(B, N, r)
  local X = B
  local V = {} -- array enorme, proposital

  -- Fase 1: preenche o array V
  for i = 0, N - 1 do
    V[i + 1] = X
    X = blockmix(X, r)
  end

  -- Fase 2: acesso aleatorio a V
  for i = 0, N - 1 do
    -- Integerify: pega os ultimos 64 bytes de X como little-endian u32
    -- e tira modulo N (q eh potencia de 2, entao AND com N-1)
    local last_64 = string.sub(X, #X - 63)
    local j = bitwise.bytes_to_u32(
      string.byte(last_64, 4),
      string.byte(last_64, 3),
      string.byte(last_64, 2),
      string.byte(last_64, 1)
    )
    j = bitwise.band(j, N - 1)  -- mod N (ja que N eh potencia de 2)
    -- print("romix: i=" .. i .. " j=" .. j)
    j = j + 1  -- Lua e 1-indexed

    X = blockmix(bytes.xor(X, V[j]), r)
  end

  return X
end


--------------------------------------------------------------------------------
-- Funcoes publicas
--------------------------------------------------------------------------------

-- scrypt(password, salt, N, r, p, dkLen)
-- password e salt sao strings
-- N = custo CPU/memoria (precisa ser potencia de 2)
-- r = parametro de tamanho de bloco
-- p = parametro de paralelizacao
-- dkLen = comprimento desejado em bytes
function scrypt.scrypt(password, salt, N, r, p, dkLen)
  assert(N > 1 and bitwise.band(N, N - 1) == 0, "N precisa ser potencia de 2")
  assert(r > 0, "r precisa ser > 0")
  assert(p > 0, "p precisa ser > 0")
  assert(dkLen > 0, "dkLen precisa ser > 0")

  -- Passo 1: B = PBKDF2-HMAC-SHA256(password, salt, 1, p * 128 * r)
  local B = pbkdf2_mod.derive(password, salt, 1, p * 128 * r, sha256.sha256_bytes, 64)

  -- Passo 2: pra cada bloco B_i, aplica ROMix
  local block_len = 128 * r
  local out_blocks = {}

  for i = 0, p - 1 do
    local offset = i * block_len + 1
    local B_i = string.sub(B, offset, offset + block_len - 1)
    out_blocks[i + 1] = romix(B_i, N, r)
  end

  local B_prime = table.concat(out_blocks)

  -- Passo 3: PBKDF2-HMAC-SHA256(password, B', 1, dkLen)
  return pbkdf2_mod.derive(password, B_prime, 1, dkLen, sha256.sha256_bytes, 64)
end

-- Versao que retorna em hex (mais facil de debugar)
function scrypt.scrypt_hex(password, salt, N, r, p, dkLen)
  return bytes.to_hex(scrypt.scrypt(password, salt, N, r, p, dkLen))
end

return scrypt
