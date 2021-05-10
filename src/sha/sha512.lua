-- SHA-512 em Lua puro
-- Baseado no FIPS 180-4
-- Isso foi bem mais dificil que o SHA-256 porque o Lua 5.1 nao tem suporte
-- nativo a inteiros de 64 bits. Cada "word" de 64 bits virou um par {hi, lo}.
-- TODO: testar com varios vetores, talvez tenha algum bug nos shifts

local bitwise = require("src.utils.bitwise")
local sha512 = {}

-- ============================================================
-- Helpers para operacoes com 64 bits usando pares {hi, lo}
-- onde hi = bits 63..32, lo = bits 31..0
-- ============================================================

local function mask32(x)
  return bitwise.band(x, 0xFFFFFFFF)
end

-- Soma de dois numeros de 64 bits (com carry)
local function u64_add(a, b)
  local lo = a[2] + b[2]
  local carry = 0
  if lo >= 0x100000000 then
    carry = 1
    lo = lo % 0x100000000
  end
  local hi = mask32(a[1] + b[1] + carry)
  return {hi, lo}
end

-- XOR de dois 64 bits
local function u64_xor(a, b)
  return {bitwise.bxor(a[1], b[1]), bitwise.bxor(a[2], b[2])}
end

-- AND de dois 64 bits
local function u64_and(a, b)
  return {bitwise.band(a[1], b[1]), bitwise.band(a[2], b[2])}
end

-- OR de dois 64 bits
local function u64_or(a, b)
  return {bitwise.bor(a[1], b[1]), bitwise.bor(a[2], b[2])}
end

-- NOT de um 64 bits (complemento de 64 bits)
local function u64_not(a)
  return {bitwise.bnot(a[1]), bitwise.bnot(a[2])}
end

-- Rotacao a direita de 64 bits
local function u64_rotr(x, n)
  n = n % 64
  if n == 0 then
    return {x[1], x[2]}
  end
  if n == 32 then
    -- so troca hi e lo
    return {x[2], x[1]}
  end
  if n < 32 then
    local hi = mask32(bitwise.bor(bitwise.rshift(x[1], n), bitwise.lshift(x[2], 32 - n)))
    local lo = mask32(bitwise.bor(bitwise.rshift(x[2], n), bitwise.lshift(x[1], 32 - n)))
    return {hi, lo}
  end
  -- n > 32: aplica rotr por 32 primeiro (swap), depois rotr pelo restante
  local n2 = n - 32
  return u64_rotr({x[2], x[1]}, n2)
end

-- Shift right logico de 64 bits (nao rotaciona, bits que saem viram 0)
local function u64_shr(x, n)
  if n >= 64 then
    return {0, 0}
  end
  if n == 0 then
    return {x[1], x[2]}
  end
  if n < 32 then
    local hi = bitwise.rshift(x[1], n)
    local lo = mask32(bitwise.bor(bitwise.rshift(x[2], n), bitwise.lshift(x[1], 32 - n)))
    return {hi, lo}
  end
  -- n >= 32
  local n2 = n - 32
  local hi = 0
  local lo = bitwise.rshift(x[1], n2)
  return {hi, lo}
end

-- Converte 8 bytes (big endian) pra um {hi, lo}
local function bytes_to_u64(s, offset)
  local b1 = string.byte(s, offset)
  local b2 = string.byte(s, offset + 1)
  local b3 = string.byte(s, offset + 2)
  local b4 = string.byte(s, offset + 3)
  local b5 = string.byte(s, offset + 4)
  local b6 = string.byte(s, offset + 5)
  local b7 = string.byte(s, offset + 6)
  local b8 = string.byte(s, offset + 7)
  local hi = bitwise.bytes_to_u32(b1, b2, b3, b4)
  local lo = bitwise.bytes_to_u32(b5, b6, b7, b8)
  return {hi, lo}
end

-- Converte {hi, lo} pra 8 bytes (big endian)
local function u64_to_bytes(x)
  return bitwise.u32_to_bytes(x[1]) .. bitwise.u32_to_bytes(x[2])
end

-- ============================================================
-- Constantes K do SHA-512 (80 constantes de 64 bits cada)
-- Primeiros 64 bits das partes fracionarias das raizes cubicas
-- dos primeiros 80 primos
-- ============================================================

local K = {
  {0x428a2f98, 0xd728ae22}, {0x71374491, 0x23ef65cd},
  {0xb5c0fbcf, 0xec4d3b2f}, {0xe9b5dba5, 0x8189dbbc},
  {0x3956c25b, 0xf348b538}, {0x59f111f1, 0xb605d019},
  {0x923f82a4, 0xaf194f9b}, {0xab1c5ed5, 0xda6d8118},
  {0xd807aa98, 0xa3030242}, {0x12835b01, 0x45706fbe},
  {0x243185be, 0x4ee4b28c}, {0x550c7dc3, 0xd5ffb4e2},
  {0x72be5d74, 0xf27b896f}, {0x80deb1fe, 0x3b1696b1},
  {0x9bdc06a7, 0x25c71235}, {0xc19bf174, 0xcf692694},
  {0xe49b69c1, 0x9ef14ad2}, {0xefbe4786, 0x384f25e3},
  {0x0fc19dc6, 0x8b8cd5b5}, {0x240ca1cc, 0x77ac9c65},
  {0x2de92c6f, 0x592b0275}, {0x4a7484aa, 0x6ea6e483},
  {0x5cb0a9dc, 0xbd41fbd4}, {0x76f988da, 0x831153b5},
  {0x983e5152, 0xee66dfab}, {0xa831c66d, 0x2db43210},
  {0xb00327c8, 0x98fb213f}, {0xbf597fc7, 0xbeef0ee4},
  {0xc6e00bf3, 0x3da88fc2}, {0xd5a79147, 0x930aa725},
  {0x06ca6351, 0xe003826f}, {0x14292967, 0x0a0e6e70},
  {0x27b70a85, 0x46d22ffc}, {0x2e1b2138, 0x5c26c926},
  {0x4d2c6dfc, 0x5ac42aed}, {0x53380d13, 0x9d95b3df},
  {0x650a7354, 0x8baf63de}, {0x766a0abb, 0x3c77b2a8},
  {0x81c2c92e, 0x47edaee6}, {0x92722c85, 0x1482353b},
  {0xa2bfe8a1, 0x4cf10364}, {0xa81a664b, 0xbc423001},
  {0xc24b8b70, 0xd0f89791}, {0xc76c51a3, 0x0654be30},
  {0xd192e819, 0xd6ef5218}, {0xd6990624, 0x5565a910},
  {0xf40e3585, 0x5771202a}, {0x106aa070, 0x32bbd1b8},
  {0x19a4c116, 0xb8d2d0c8}, {0x1e376c08, 0x5141ab53},
  {0x2748774c, 0xdf8eeb99}, {0x34b0bcb5, 0xe19b48a8},
  {0x391c0cb3, 0xc5c95a63}, {0x4ed8aa4a, 0xe3418acb},
  {0x5b9cca4f, 0x7763e373}, {0x682e6ff3, 0xd6b2b8a3},
  {0x748f82ee, 0x5defb2fc}, {0x78a5636f, 0x43172f60},
  {0x84c87814, 0xa1f0ab72}, {0x8cc70208, 0x1a6439ec},
  {0x90befffa, 0x23631e28}, {0xa4506ceb, 0xde82bde9},
  {0xbef9a3f7, 0xb2c67915}, {0xc67178f2, 0xe372532b},
  {0xca273ece, 0xea26619c}, {0xd186b8c7, 0x21c0c207},
  {0xeada7dd6, 0xcde0eb1e}, {0xf57d4f7f, 0xee6ed178},
  {0x06f067aa, 0x72176fba}, {0x0a637dc5, 0xa2c898a6},
  {0x113f9804, 0xbef90dae}, {0x1b710b35, 0x131c471b},
  {0x28db77f5, 0x23047d84}, {0x32caab7b, 0x40c72493},
  {0x3c9ebe0a, 0x15c9bebc}, {0x431d67c4, 0x9c100d4c},
  {0x4cc5d4be, 0xcb3e42b6}, {0x597f299c, 0xfc657e2a},
  {0x5fcb6fab, 0x3ad6faec}, {0x6c44198c, 0x4a475817},
}

-- Valores iniciais de H (primeiros 64 bits das partes fracionarias
-- das raizes quadradas dos primeiros 8 primos)
local H0_init = {
  {0x6a09e667, 0xf3bcc908},
  {0xbb67ae85, 0x84caa73b},
  {0x3c6ef372, 0xfe94f82b},
  {0xa54ff53a, 0x5f1d36f1},
  {0x510e527f, 0xade682d1},
  {0x9b05688c, 0x2b3e6c1f},
  {0x1f83d9ab, 0xfb41bd6b},
  {0x5be0cd19, 0x137e2179},
}

-- ============================================================
-- Funcoes do SHA-512
-- ============================================================

local function Ch(x, y, z)
  return u64_xor(u64_and(x, y), u64_and(u64_not(x), z))
end

local function Maj(x, y, z)
  return u64_xor(u64_xor(u64_and(x, y), u64_and(x, z)), u64_and(y, z))
end

-- Σ0 maiusculo
local function Sigma0(x)
  return u64_xor(u64_xor(u64_rotr(x, 28), u64_rotr(x, 34)), u64_rotr(x, 39))
end

-- Σ1 maiusculo
local function Sigma1(x)
  return u64_xor(u64_xor(u64_rotr(x, 14), u64_rotr(x, 18)), u64_rotr(x, 41))
end

-- σ0 minusculo
local function sigma0(x)
  return u64_xor(u64_xor(u64_rotr(x, 1), u64_rotr(x, 8)), u64_shr(x, 7))
end

-- σ1 minusculo
local function sigma1(x)
  return u64_xor(u64_xor(u64_rotr(x, 19), u64_rotr(x, 61)), u64_shr(x, 6))
end

-- ============================================================
-- Preprocessamento da mensagem (padding)
-- ============================================================

local function preprocess(msg)
  local len_bits_hi = math.floor((#msg * 8) / 0x100000000)
  local len_bits_lo = (#msg * 8) % 0x100000000

  -- -- debug
  -- print("msg len bits: hi=" .. len_bits_hi .. " lo=" .. len_bits_lo)

  local padded = msg .. string.char(0x80)

  local pad_len = (112 - (#padded % 128)) % 128
  if pad_len > 0 then
    padded = padded .. string.rep(string.char(0x00), pad_len)
  end

  -- Adiciona o comprimento como 16 bytes (128 bits, big endian)
  -- Primeiro os 64 bits superiores (0 pra mensagens < 2^64 bits),
  -- depois os 64 bits inferiores do comprimento em bits
  -- O comprimento em bits é #msg * 8, quebrado em duas partes de 32 bits
  padded = padded
    .. bitwise.u32_to_bytes(0) .. bitwise.u32_to_bytes(0)
    .. bitwise.u32_to_bytes(len_bits_hi) .. bitwise.u32_to_bytes(len_bits_lo)

  return padded
end

-- ============================================================
-- Compressao: processa um bloco de 128 bytes
-- ============================================================

local function compress(H, block)
  local W = {}

  -- Prepara o schedule W[0..15]
  for t = 0, 15 do
    W[t] = bytes_to_u64(block, t * 8 + 1)
  end

  -- Estende para W[16..79]
  for t = 16, 79 do
    -- W[t] = sigma1(W[t-2]) + W[t-7] + sigma0(W[t-15]) + W[t-16]
    local s1 = sigma1(W[t - 2])
    local s0 = sigma0(W[t - 15])
    local sum = u64_add(u64_add(s1, W[t - 7]), u64_add(s0, W[t - 16]))
    W[t] = sum
    -- print("W[" .. t .. "] = " .. W[t][1] .. "," .. W[t][2])
  end

  -- Inicializa variaveis de trabalho
  local a = H[1]; local b = H[2]; local c = H[3]; local d = H[4]
  local e = H[5]; local f = H[6]; local g = H[7]; local h = H[8]

  -- 80 rondas
  for t = 0, 79 do
    local T1 = u64_add(u64_add(u64_add(h, Sigma1(e)), Ch(e, f, g)), u64_add(K[t + 1], W[t]))
    local T2 = u64_add(Sigma0(a), Maj(a, b, c))

    h = g
    g = f
    f = e
    e = u64_add(d, T1)
    d = c
    c = b
    b = a
    a = u64_add(T1, T2)
  end

  -- Atualiza H
  H[1] = u64_add(H[1], a)
  H[2] = u64_add(H[2], b)
  H[3] = u64_add(H[3], c)
  H[4] = u64_add(H[4], d)
  H[5] = u64_add(H[5], e)
  H[6] = u64_add(H[6], f)
  H[7] = u64_add(H[7], g)
  H[8] = u64_add(H[8], h)
end

-- ============================================================
-- Funcoes publicas
-- ============================================================

function sha512.sha512_bytes(msg)
  -- Copia H inicial
  local H = {}
  for i = 1, 8 do
    H[i] = {H0_init[i][1], H0_init[i][2]}
  end

  local padded = preprocess(msg)

  -- Processa cada bloco de 128 bytes
  for offset = 1, #padded, 128 do
    local block = string.sub(padded, offset, offset + 127)
    compress(H, block)
  end

  -- Converte para string de 64 bytes (8 words de 8 bytes cada)
  local result = {}
  for i = 1, 8 do
    result[i] = u64_to_bytes(H[i])
  end
  return table.concat(result)
end

function sha512.sha512(msg)
  local raw = sha512.sha512_bytes(msg)
  return (string.gsub(raw, ".", function(c)
    return string.format("%02x", string.byte(c))
  end))
end

return sha512
