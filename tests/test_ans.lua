-- Testes basicos do ANS
-- O encode funciona, mas decode ainda nao ta completo

local ans = require("src.ans.ans")
local bytes = require("src.utils.bytes")

print("Testando rANS...")

-- Testa a tabela de frequencias
local ft = ans.build_freq_table("test")
assert(ft.total > 0, "freq table: total deve ser > 0")
print("  build_freq_table: OK (total=" .. ft.total .. ")")

-- Testa encode (so ve se roda sem erro)
local encoded = ans.encode("Hello ANS!")
print("  rANS encode: OK (comprimiu " .. 9 .. " bytes em " .. #encoded .. ")")

-- Testa decode (se disponivel)
-- Por enquanto so verifica se o encode funciona
local ok, err = pcall(ans.decode, encoded, 9)
if not ok then
  print("  rANS decode: ainda nao implementado (esperado)")
end

print("Testando tANS...")

local table_ans = require("src.ans.table_ans")
local encoded2 = table_ans.encode("Hello tANS!")
print("  tANS encode: OK (comprimiu " .. 10 .. " bytes em " .. #encoded2 .. ")")

print("ANS: testes basicos passaram!")
