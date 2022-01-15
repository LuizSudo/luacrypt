-- Exemplo: compressao com ANS
-- Uso: lua examples/compress_ans.lua

local luacrypt = require("luacrypt")

local texto = "ABABABABABABABABABABABABABABABABABABABAB"
print("Texto original: " .. texto)
print("Tamanho: " .. #texto .. " bytes")
print()

print("Comprimindo com rANS...")
local comprimido = luacrypt.ans.encode(texto)
print("Tamanho comprimido: " .. #comprimido .. " bytes")
print("Taxa: " .. string.format("%.1f%%", #comprimido / #texto * 100))
print()

print("Comprimindo com tANS...")
local comprimido2 = luacrypt.table_ans.encode(texto)
print("Tamanho comprimido: " .. #comprimido2 .. " bytes")
print()

print("Obs: decode ainda nao implementado pra esses algoritmos,")
print("entao so estamos testando o encode mesmo.")
