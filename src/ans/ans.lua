-- rANS (range Asymmetric Numeral Systems)
-- Implementacao basica baseada nos papers do Jarek Duda
-- Nao sei se ta 100% certo, mas parece funcionar pra dados simples
--
-- TODO: testar com dados maiores, talvez tenha bug no encoding

local bitwise = require("src.utils.bitwise")
local bytes = require("src.utils.bytes")

local ans = {}

-- Estado inicial do rANS
local STATE_MIN = bitwise.lshift(1, 23)  -- 8 million
local STATE_MAX = bitwise.lshift(1, 31)  -- 2 billion

-- Constroi tabela de frequencias a partir dos dados
function ans.build_freq_table(data)
  local freq = {}
  for i = 1, 256 do freq[i] = 0 end

  for i = 1, #data do
    local b = string.byte(data, i) + 1
    freq[b] = freq[b] + 1
  end

  -- Garante que todo simbolo tem pelo menos freq 1
  for i = 1, 256 do
    if freq[i] == 0 then
      freq[i] = 1
    end
  end

  local cumul = {}
  local total = 0
  for i = 1, 256 do
    cumul[i] = total
    total = total + freq[i]
  end

  return { freq = freq, cumul = cumul, total = total }
end

-- Codifica dados usando rANS
function ans.encode(data)
  if #data == 0 then return "" end

  local ft = ans.build_freq_table(data)
  local freq = ft.freq
  local cumul = ft.cumul
  local total = ft.total

  -- print("total=" .. total .. " state_min=" .. STATE_MIN)

  local stream = {}
  local state = STATE_MIN

  for i = 1, #data do
    local b = string.byte(data, i) + 1
    local f = freq[b]
    local c = cumul[b]

    -- Enquanto o estado for grande demais, emite bytes (LSB primeiro)
    local limit = math.floor(bitwise.rshift(STATE_MAX, 8) / f)
    while state >= limit do
      stream[#stream + 1] = string.char(bitwise.band(state, 0xFF))
      state = bitwise.rshift(state, 8)
    end

    -- rANS: state' = floor(state / f) * total + c + (state % f)
    state = math.floor(state / f) * total + c + (state % f)
  end

  -- Emite o estado final
  while state > 0 do
    stream[#stream + 1] = string.char(bitwise.band(state, 0xFF))
    state = bitwise.rshift(state, 8)
  end

  return table.concat(stream)
end

-- Decodifica dados rANS
-- NOTA: precisa da tabela de frequencias, que nao e armazenada junto
-- no encode. Isso e um problema de design. Pra uso real, a tabela
-- precisaria ser serializada no cabecalho.
--
-- Por enquanto essa funcao nao funciona sem a tabela externa.
-- TODO: implementar serializacao da tabela no cabecalho

function ans.decode(encoded, original_length)
  -- Pra funcionar, precisa reconstruir o estado e ter a tabela de freq
  -- Por ora, retorna erro pedindo pra implementar o cabecalho
  error("ans.decode: precisa da tabela de frequencias armazenada no cabecalho. Implementar depois.")
end

-- Versao que recebe a tabela de frequencias externamente
function ans.decode_with_freq(encoded, ft, original_length)
  local state = 0
  for i = #encoded, 1, -1 do
    state = bitwise.bor(bitwise.lshift(state, 8), string.byte(encoded, i))
  end

  local freq = ft.freq
  local cumul = ft.cumul
  local total = ft.total

  local result = {}
  local remaining = original_length

  while remaining > 0 do
    -- Encontra o simbolo: procura na tabela cumulativa
    local slot = state % total
    local sym = 0
    for i = 256, 1, -1 do
      if cumul[i] <= slot then
        sym = i - 1
        break
      end
    end

    -- print("decode: state=" .. state .. " slot=" .. slot .. " sym=" .. sym)
    result[remaining] = string.char(sym)
    remaining = remaining - 1

    -- rANS decode: state = f * floor(state / total) + (state % total) - cumul
    local f = freq[sym + 1]
    local c = cumul[sym + 1]
    state = f * math.floor(state / total) + slot - c

    -- Renormaliza: le bytes enquanto estado for muito pequeno
    while state < STATE_MIN do
      state = bitwise.bor(bitwise.lshift(state, 8), string.byte(encoded, #encoded))
      encoded = string.sub(encoded, 1, #encoded - 1)
    end
  end

  return table.concat(result)
end

return ans
