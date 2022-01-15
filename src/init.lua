-- luacrypt - Biblioteca criptografica em Lua puro
-- Feita pra aprendizado, NAO usar em producao!
--
-- Uso:
--   local luacrypt = require("luacrypt")
--   local hash = luacrypt.sha256("hello world")

local luacrypt = {}

-- Utilitarios (acessiveis mas raramente necessarios)
luacrypt.utils = {}
luacrypt.utils.bitwise = require("src.utils.bitwise")
luacrypt.utils.bytes   = require("src.utils.bytes")
luacrypt.utils.xor     = require("src.utils.xor")

-- SHA
local sha256_mod = require("src.sha.sha256")
local sha512_mod = require("src.sha.sha512")
luacrypt.sha256      = sha256_mod.sha256       -- hex string
luacrypt.sha256_bytes = sha256_mod.sha256_bytes -- raw bytes
luacrypt.sha512      = sha512_mod.sha512
luacrypt.sha512_bytes = sha512_mod.sha512_bytes

-- HMAC
local hmac_mod = require("src.hmac.hmac")
luacrypt.hmac_sha256      = hmac_mod.hmac_sha256
luacrypt.hmac_sha256_bytes = hmac_mod.hmac_sha256_bytes
luacrypt.hmac_sha512      = hmac_mod.hmac_sha512
luacrypt.hmac_sha512_bytes = hmac_mod.hmac_sha512_bytes

-- AES
luacrypt.aes       = require("src.aes.aes")
luacrypt.aes_modes = require("src.aes.modes")

-- ANS (compressao)
luacrypt.ans       = require("src.ans.ans")
luacrypt.table_ans = require("src.ans.table_ans")

-- Scrypt
luacrypt.scrypt = require("src.scrypt.scrypt")
luacrypt.pbkdf2 = require("src.scrypt.pbkdf2")

-- Argon2
luacrypt.argon2 = require("src.argon2.argon2")
luacrypt.blake2b = require("src.argon2.blake2b")

-- RSA
luacrypt.rsa    = require("src.rsa.rsa")
luacrypt.bignum = require("src.rsa.bignum")

return luacrypt
