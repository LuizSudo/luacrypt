-- SHA-256 em Lua puro
-- Baseado no FIPS 180-4
-- Tentei seguir o algoritmo passo a passo, nao sei se ta 100% certo
-- TODO: testar com mais vetores

local bitwise = require("src.utils.bitwise")
local sha256 = {}

-- Constantes K (primeiros 32 bits das partes fracionarias das raizes cubicas
-- dos primeiros 64 primos)
local K = {
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
  0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
  0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
  0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
  0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
  0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

-- Valores iniciais de H (primeiros 32 bits das partes fracionarias
-- das raizes quadradas dos primeiros 8 primos)
local H0_init = {
  0x6a09e667,
  0xbb67ae85,
  0x3c6ef372,
  0xa54ff53a,
  0x510e527f,
  0x9b05688c,
  0x1f83d9ab,
  0x5be0cd19,
}

-- Faz o padding da mensagem conforme FIPS 180-4
-- Adiciona o bit 1, depois zeros, e entao o comprimento em bits
local function preprocess(msg)
  local len_bits = #msg * 8
  -- primeiro byte: 0x80 (binary 10000000)
  local padded = msg .. string.char(0x80)

  -- calcula quantos zeros precisa ate ficar (len ≡ 56 mod 64)
  local pad_len = (56 - (#padded % 64)) % 64
  if pad_len > 0 then
    padded = padded .. string.rep(string.char(0x00), pad_len)
  end

  -- adiciona o comprimento em bits como 8 bytes (big endian)
  -- Lua 5.1 nao tem inteiro 64-bit nativo, entao fazemos em 2 partes
  local hi = math.floor(len_bits / 0x100000000)
  local lo = len_bits % 0x100000000
  padded = padded .. string.char(
    bitwise.get_byte(hi, 3), bitwise.get_byte(hi, 2),
    bitwise.get_byte(hi, 1), bitwise.get_byte(hi, 0),
    bitwise.get_byte(lo, 3), bitwise.get_byte(lo, 2),
    bitwise.get_byte(lo, 1), bitwise.get_byte(lo, 0)
  )

  -- print("preprocess done, len = " .. #padded)
  return padded
end

-- Converte 4 bytes (big endian) pra um numero de 32 bits
local function bytes_to_u32(s, offset)
  local b1 = string.byte(s, offset)
  local b2 = string.byte(s, offset + 1)
  local b3 = string.byte(s, offset + 2)
  local b4 = string.byte(s, offset + 3)
  return bitwise.bytes_to_u32(b1, b2, b3, b4)
end

-- Funcoes auxiliares do SHA-256
-- (definidas como locais pra ficar mais rapido, espero)

local function Ch(x, y, z)
  -- (x & y) ^ (~x & z)
  return bitwise.bxor(bitwise.band(x, y), bitwise.band(bitwise.bnot(x), z))
end

local function Maj(x, y, z)
  -- (x & y) ^ (x & z) ^ (y & z)
  return bitwise.bxor(bitwise.bxor(bitwise.band(x, y), bitwise.band(x, z)), bitwise.band(y, z))
end

-- Σ0 (maiusculo) - rotacionado
local function Sigma0(x)
  return bitwise.bxor(bitwise.bxor(bitwise.ror(x, 2), bitwise.ror(x, 13)), bitwise.ror(x, 22))
end

local function Sigma1(x)
  return bitwise.bxor(bitwise.bxor(bitwise.ror(x, 6), bitwise.ror(x, 11)), bitwise.ror(x, 25))
end

-- σ0 (minusculo)
local function sigma0(x)
  return bitwise.bxor(bitwise.bxor(bitwise.ror(x, 7), bitwise.ror(x, 18)), bitwise.rshift(x, 3))
end

local function sigma1(x)
  return bitwise.bxor(bitwise.bxor(bitwise.ror(x, 17), bitwise.ror(x, 19)), bitwise.rshift(x, 10))
end

-- Processa um bloco de 64 bytes (512 bits) e atualiza o estado H
local function compress(H, block)
  local W = {}

  -- Prepara o schedule W[0..15] a partir do bloco
  for t = 0, 15 do
    W[t] = bytes_to_u32(block, t * 4 + 1)
  end

  -- Estende para W[16..63]
  -- print("extendendo W...")
  for t = 16, 63 do
    W[t] = bitwise.band(
      sigma1(W[t - 2]) + W[t - 7] + sigma0(W[t - 15]) + W[t - 16],
      0xFFFFFFFF
    )
    -- TODO: sera que o band e necessario aqui? acho que sim pra evitar overflow
  end

  -- Inicializa as variaveis de trabalho
  local a, b, c, d, e, f, g, h
  a = H[1]; b = H[2]; c = H[3]; d = H[4]
  e = H[5]; f = H[6]; g = H[7]; h = H[8]

  -- Loop principal de 64 rondas
  for t = 0, 63 do
    local T1 = bitwise.band(h + Sigma1(e) + Ch(e, f, g) + K[t + 1] + W[t], 0xFFFFFFFF)
    local T2 = bitwise.band(Sigma0(a) + Maj(a, b, c), 0xFFFFFFFF)

    h = g
    g = f
    f = e
    e = bitwise.band(d + T1, 0xFFFFFFFF)
    d = c
    c = b
    b = a
    a = bitwise.band(T1 + T2, 0xFFFFFFFF)

    -- if t % 16 == 0 then
    --   print("round " .. t .. ": a=" .. a)
    -- end
  end

  -- Atualiza H
  H[1] = bitwise.band(H[1] + a, 0xFFFFFFFF)
  H[2] = bitwise.band(H[2] + b, 0xFFFFFFFF)
  H[3] = bitwise.band(H[3] + c, 0xFFFFFFFF)
  H[4] = bitwise.band(H[4] + d, 0xFFFFFFFF)
  H[5] = bitwise.band(H[5] + e, 0xFFFFFFFF)
  H[6] = bitwise.band(H[6] + f, 0xFFFFFFFF)
  H[7] = bitwise.band(H[7] + g, 0xFFFFFFFF)
  H[8] = bitwise.band(H[8] + h, 0xFFFFFFFF)
end

-- Retorna o hash como bytes crus
function sha256.sha256_bytes(msg)
  -- Copia os valores iniciais de H
  local H = {}
  for i = 1, 8 do
    H[i] = H0_init[i]
  end

  local padded = preprocess(msg)

  -- Processa cada bloco de 64 bytes
  for offset = 1, #padded, 64 do
    local block = string.sub(padded, offset, offset + 63)
    compress(H, block)
  end

  -- Converte para string de 32 bytes (8 words de 4 bytes cada)
  local result = {}
  for i = 1, 8 do
    result[i] = bitwise.u32_to_bytes(H[i])
  end
  return table.concat(result)
end

-- Retorna o hash como string hexadecimal
function sha256.sha256(msg)
  local raw = sha256.sha256_bytes(msg)
  return (string.gsub(raw, ".", function(c)
    return string.format("%02x", string.byte(c))
  end))
end

return sha256
