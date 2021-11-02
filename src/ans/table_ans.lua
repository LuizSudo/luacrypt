-- tANS (table-based Asymmetric Numeral Systems)
-- Variante que usa tabelas pre-computadas pra ser mais rapida
-- Baseado no paper do Jarek Duda
--
-- Ainda to entendendo como funciona direito, pode ter erro

local bitwise = require("src.utils.bitwise")
local bytes = require("src.utils.bytes")

local table_ans = {}

-- Numero de estados na tabela (potencia de 2)
local L = 1024

-- Pre-computa as tabelas de encoding e decoding
-- Retorna { encoding_table, decoding_table, scaled_freq, total }
function table_ans.build_tables(data)
  local freq = {}
  for i = 1, 256 do freq[i] = 0 end

  for i = 1, #data do
    local b = string.byte(data, i) + 1
    freq[b] = freq[b] + 1
  end

  for i = 1, 256 do
    if freq[i] == 0 then freq[i] = 1 end
  end

  -- Frequencias escaladas pra caber em L slots
  local total_original = 0
  for i = 1, 256 do total_original = total_original + freq[i] end

  local scaled_freq = {}
  for i = 1, 256 do
    scaled_freq[i] = math.max(1, math.floor(freq[i] * L / total_original))
  end

  -- Ajusta pro total dar exato L
  local sum = 0
  for i = 1, 256 do sum = sum + scaled_freq[i] end
  if sum < L then
    scaled_freq[256] = scaled_freq[256] + (L - sum)
  elseif sum > L then
    scaled_freq[256] = scaled_freq[256] - (sum - L)
  end

  -- Decoding table: mapeia slot (1..L) -> { symbol, slot_num }
  local decoding_table = {}
  local slot = 1
  for sym = 1, 256 do
    for _ = 1, scaled_freq[sym] do
      decoding_table[slot] = { symbol = sym - 1, slot_num = slot }
      slot = slot + 1
    end
  end

  -- Encoding table: pra cada simbolo, lista os slots
  local encoding_table = {}
  for i = 0, 255 do encoding_table[i] = {} end
  for slot_num = 1, L do
    local sym = decoding_table[slot_num].symbol
    encoding_table[sym][#encoding_table[sym] + 1] = slot_num
  end

  return {
    encoding_table = encoding_table,
    decoding_table = decoding_table,
    scaled_freq = scaled_freq,
    total = L
  }
end

-- Codifica dados usando tANS
function table_ans.encode(data)
  if #data == 0 then return "" end

  local tables = table_ans.build_tables(data)
  local et = tables.encoding_table
  local total = tables.total

  local state = L
  local stream = {}

  for i = 1, #data do
    local sym = string.byte(data, i)
    local slots = et[sym]
    local ns = #slots

    -- Emite bytes enquanto state >= 2 * ns
    while state >= bitwise.lshift(ns, 1) do
      stream[#stream + 1] = string.char(bitwise.band(state, 0xFF))
      state = bitwise.rshift(state, 8)
    end

    -- Pega slot baseado no estado atual
    local slot_idx = (state - 1) % ns + 1
    local slot = slots[slot_idx]

    -- tANS: state' = floor(state / ns) * total + slot
    state = math.floor(state / ns) * total + slot
  end

  while state > 0 do
    stream[#stream + 1] = string.char(bitwise.band(state, 0xFF))
    state = bitwise.rshift(state, 8)
  end

  return table.concat(stream)
end

-- Decodifica dados usando tANS
function table_ans.decode(encoded, original_length)
  error("table_ans.decode: implementar depois (precisa do cabecalho)")
end

return table_ans
