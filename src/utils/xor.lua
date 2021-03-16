-- XOR helpers
-- Nada demais, so xor em strings mesmo

local bitwise = require("src.utils.bitwise")
local xor = {}

-- XOR entre duas strings byte a byte
function xor.xor_bytes(a, b)
  assert(#a == #b, "xor_bytes: strings precisam ter o mesmo tamanho")
  local t = {}
  for i = 1, #a do
    t[i] = string.char(bitwise.bxor(string.byte(a, i), string.byte(b, i)))
  end
  return table.concat(t)
end

-- XOR entre dois numeros (32 bits)
function xor.xor_u32(a, b)
  return bitwise.bxor(a, b)
end

return xor
