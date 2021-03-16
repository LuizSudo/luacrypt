-- Utilitarios para manipulacao de bytes, hex, strings
-- Feito pra ser simples, nada muito fancy

local bitwise = require("src.utils.bitwise")
local bytes = {}

-- Converte hex string pra bytes (string binaria)
-- Exemplo: bytes.from_hex("aabb") -> "\xaa\xbb"
function bytes.from_hex(s)
  s = s:gsub("%s+", "")
  assert(#s % 2 == 0, "hex string deve ter tamanho par")
  return (s:gsub("(%x%x)", function(h)
    return string.char(tonumber(h, 16))
  end))
end

-- Converte bytes pra hex string
-- Exemplo: bytes.to_hex("\xaa\xbb") -> "aabb"
function bytes.to_hex(s)
  return (s:gsub(".", function(c)
    return string.format("%02x", string.byte(c))
  end))
end

-- Converte string Lua pra bytes (so pega os bytes mesmo)
function bytes.from_string(s)
  return s
end

-- Converte bytes pra string Lua (mesma coisa, mas explicito)
function bytes.to_string(s)
  return s
end

-- Converte array de numeros (0-255) pra string binaria
function bytes.from_array(arr)
  return string.char(unpack(arr))
end

-- Converte string binaria pra array de numeros
function bytes.to_array(s)
  local arr = {}
  for i = 1, #s do
    arr[i] = string.byte(s, i)
  end
  return arr
end

-- Converte numero pra 4 bytes (big endian) -- atalho pro bitwise
function bytes.u32_to_bytes(x)
  return bitwise.u32_to_bytes(x)
end

-- Concatena duas ou mais strings de bytes
function bytes.concat(...)
  return table.concat({...})
end

-- Pega um slice de bytes (1-indexed, inclusive)
function bytes.sub(s, i, j)
  return string.sub(s, i, j or -1)
end

-- Preenche a string ate um certo tamanho com um byte
function bytes.pad(s, size, byte_val)
  byte_val = byte_val or 0
  local pad_len = size - #s
  if pad_len <= 0 then return s end
  return s .. string.rep(string.char(byte_val), pad_len)
end

-- Xor entre duas strings de bytes byte a byte
-- (wrapper pro xor.lua, so pra nao ter que importar os dois)
function bytes.xor(a, b)
  assert(#a == #b, "bytes.xor: tamanhos diferentes")
  local res = {}
  for i = 1, #a do
    res[i] = string.char(bitwise.bxor(string.byte(a, i), string.byte(b, i)))
  end
  return table.concat(res)
end

return bytes
