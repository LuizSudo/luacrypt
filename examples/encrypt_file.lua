-- Exemplo: cifrar um arquivo usando AES-256-CBC
-- Uso: lua examples/encrypt_file.lua <arquivo>

local luacrypt = require("luacrypt")
local bytes = luacrypt.utils.bytes

local filename = arg[1]
if not filename then
  print("Uso: lua examples/encrypt_file.lua <arquivo>")
  os.exit(1)
end

-- Le o arquivo
local f = io.open(filename, "rb")
if not f then
  print("Erro: nao consegui abrir " .. filename)
  os.exit(1)
end

local data = f:read("*all")
f:close()

print("Arquivo: " .. filename .. " (" .. #data .. " bytes)")

-- Gera chave a partir de uma senha (usando SHA-256)
print("Digite a senha: ")
local senha = io.read()
local chave = luacrypt.sha256_bytes(senha)

-- Gera IV aleatorio (em Lua puro, usamos um IV fixo pra exemplo)
-- Na vida real, use um gerador aleatorio de verdade!
local iv = string.rep(string.char(0x42), 16)

-- Faz padding PKCS7
local block_size = 16
local pad_len = block_size - (#data % block_size)
local padded = data .. string.rep(string.char(pad_len), pad_len)

-- Cifra
print("Cifrando com AES-256-CBC...")
local ciphertext = luacrypt.aes_modes.cbc_encrypt(chave, iv, padded)

-- Salva IV + ciphertext
local out = io.open(filename .. ".enc", "wb")
out:write(iv)
out:write(ciphertext)
out:close()

print("Arquivo cifrado: " .. filename .. ".enc (" .. #ciphertext + 16 .. " bytes)")

-- Exibe o hash do arquivo original (pra verificacao)
print("SHA-256 original: " .. luacrypt.sha256(data))
