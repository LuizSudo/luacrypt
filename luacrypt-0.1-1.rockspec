package = "luacrypt"
version = "0.1-1"

source = {
  url = "git://TODO/luacrypt.git",
}

description = {
  summary = "Biblioteca criptografica em Lua puro para aprendizado",
  detailed = [[
    luacrypt implementa algoritmos criptograficos e de compressao
    do zero em Lua 5.1 puro, sem dependencias externas.
    Feito para aprendizado, NAO usar em producao.
  ]],
  homepage = "TODO",
  license = "MIT",
}

dependencies = {
}

build = {
  type = "builtin",
  modules = {
    luacrypt = "src/init.lua",
    ["luacrypt.utils.bitwise"] = "src/utils/bitwise.lua",
    ["luacrypt.utils.bytes"] = "src/utils/bytes.lua",
    ["luacrypt.utils.xor"] = "src/utils/xor.lua",
    ["luacrypt.sha.sha256"] = "src/sha/sha256.lua",
    ["luacrypt.sha.sha512"] = "src/sha/sha512.lua",
    ["luacrypt.hmac.hmac"] = "src/hmac/hmac.lua",
    ["luacrypt.aes.sbox"] = "src/aes/sbox.lua",
    ["luacrypt.aes.aes"] = "src/aes/aes.lua",
    ["luacrypt.aes.modes"] = "src/aes/modes.lua",
    ["luacrypt.ans.ans"] = "src/ans/ans.lua",
    ["luacrypt.ans.table_ans"] = "src/ans/table_ans.lua",
    ["luacrypt.scrypt.pbkdf2"] = "src/scrypt/pbkdf2.lua",
    ["luacrypt.scrypt.scrypt"] = "src/scrypt/scrypt.lua",
    ["luacrypt.argon2.blake2b"] = "src/argon2/blake2b.lua",
    ["luacrypt.argon2.argon2"] = "src/argon2/argon2.lua",
    ["luacrypt.rsa.bignum"] = "src/rsa/bignum.lua",
    ["luacrypt.rsa.rsa"] = "src/rsa/rsa.lua",
  },
}
