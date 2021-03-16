-- Operacoes bit a bit para Lua 5.1
-- Tenta usar a lib bit do LuaJIT primeiro, fallback pra implementacao pura
-- pq nem todo mundo tem LuaJIT instalado

local bitwise = {}

-- Tenta carregar a lib nativa
local ok, bit_native = pcall(require, "bit")
if ok then
  bitwise.band = bit_native.band
  bitwise.bor  = bit_native.bor
  bitwise.bxor = bit_native.bxor
  bitwise.bnot = bit_native.bnot
  bitwise.lshift = bit_native.lshift
  bitwise.rshift = bit_native.rshift

  function bitwise.rol(x, n)
    return bit_native.bor(bit_native.lshift(x, n), bit_native.rshift(x, 32 - n))
  end

  function bitwise.ror(x, n)
    return bit_native.bor(bit_native.rshift(x, n), bit_native.lshift(x, 32 - n))
  end
else
  -- Fallback pure Lua -- mais lento mas funciona
  -- Mascara de 32 bits (trunca pra caber em 32 bits)
  local function mask32(x)
    -- Soh aceita numeros, extrai os 32 bits menos significativos
    local lo = x % 4294967296  -- 2^32
    if lo < 0 then lo = lo + 4294967296 end
    return lo
  end

  function bitwise.band(a, b)
    a = mask32(a)
    b = mask32(b)
    local res = 0
    local bit = 1
    while a > 0 and b > 0 do
      if a % 2 == 1 and b % 2 == 1 then
        res = res + bit
      end
      a = math.floor(a / 2)
      b = math.floor(b / 2)
      bit = bit * 2
    end
    return res
  end

  function bitwise.bor(a, b)
    a = mask32(a)
    b = mask32(b)
    local res = 0
    local bit = 1
    while a > 0 or b > 0 do
      if a % 2 == 1 or b % 2 == 1 then
        res = res + bit
      end
      a = math.floor(a / 2)
      b = math.floor(b / 2)
      bit = bit * 2
    end
    return res
  end

  function bitwise.bxor(a, b)
    a = mask32(a)
    b = mask32(b)
    local res = 0
    local bit = 1
    while a > 0 or b > 0 do
      local ab = a % 2
      local bb = b % 2
      if ab ~= bb then
        res = res + bit
      end
      a = math.floor(a / 2)
      b = math.floor(b / 2)
      bit = bit * 2
    end
    return res
  end

  function bitwise.bnot(x)
    return mask32(4294967295 - mask32(x))
  end

  function bitwise.lshift(x, n)
    return mask32(mask32(x) * (2 ^ n))
  end

  function bitwise.rshift(x, n)
    return math.floor(mask32(x) / (2 ^ n))
  end

  function bitwise.rol(x, n)
    return bitwise.bor(bitwise.lshift(x, n), bitwise.rshift(x, 32 - n))
  end

  function bitwise.ror(x, n)
    return bitwise.bor(bitwise.rshift(x, n), bitwise.lshift(x, 32 - n))
  end
end

-- Extra: pega um byte especifico de um numero de 32 bits (0 = LSB, 3 = MSB)
function bitwise.get_byte(x, n)
  return bitwise.band(bitwise.rshift(x, n * 8), 0xFF)
end

-- Junta 4 bytes em um numero de 32 bits (big endian)
function bitwise.bytes_to_u32(b1, b2, b3, b4)
  return bitwise.bor(
    bitwise.bor(
      bitwise.bor(
        bitwise.lshift(b1, 24),
        bitwise.lshift(b2, 16)
      ),
      bitwise.lshift(b3, 8)
    ),
    b4
  )
end

-- extrai 4 bytes de um u32 (big endian)
function bitwise.u32_to_bytes(x)
  return string.char(
    bitwise.get_byte(x, 3),
    bitwise.get_byte(x, 2),
    bitwise.get_byte(x, 1),
    bitwise.get_byte(x, 0)
  )
end

return bitwise
