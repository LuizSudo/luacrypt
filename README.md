# luacrypt

Biblioteca criptografica em Lua 5.1 puro — implementada do zero, sem dependencias externas.

⚠️ **Projeto de aprendizado.** Nao usar em producao.

## Algoritmos

| Categoria | Algoritmo | Status |
|-----------|-----------|--------|
| Hash | SHA-256, SHA-512 | ✅ |
| MAC | HMAC-SHA256, HMAC-SHA512 | ✅ |
| Cifra | AES-128/192/256 (CBC, CTR) | ✅ |
| Cifra + auth | AES-GCM | ✅ |
| KDF | scrypt (PBKDF2 + Salsa20/8) | ✅ |
| KDF | Argon2i, Argon2d, Argon2id | ✅ |
| Compressao | rANS, tANS | 🔶 encode OK, decode parcial |
| PKI | RSA (geracao, encrypt, sign) | 🚧 experimental |

## Uso

```lua
local luacrypt = require("luacrypt")

-- SHA
print(luacrypt.sha256("hello world"))

-- HMAC
print(luacrypt.hmac_sha256("chave", "mensagem"))

-- AES-CBC
local chave = string.rep("A", 16)
local iv = string.rep("\0", 16)
local ct = luacrypt.aes_modes.cbc_encrypt(chave, iv, "mensagem")
local pt = luacrypt.aes_modes.cbc_decrypt(chave, iv, ct)

-- AES-GCM
local k = string.rep("K", 16)
local nonce = string.rep("\0", 12)
local ct, tag = luacrypt.aes_modes.gcm_encrypt(k, nonce, "dados secretos")
local pt, err = luacrypt.aes_modes.gcm_decrypt(k, nonce, ct, tag)

-- scrypt
local dk = luacrypt.scrypt.scrypt("senha", "salt", 1024, 8, 1, 32)

-- Argon2
local hash = luacrypt.argon2.argon2id(3, 65536, 1, "senha", "saltsaltsalt", 32)

-- RSA (chaves pequenas so, e MUITO lento)
local kp = luacrypt.rsa.generate_keypair(64)
local msg = "abc"
local ct = luacrypt.rsa.encrypt(kp, msg)
local pt = luacrypt.rsa.decrypt(kp, ct)
```

## Instalacao

Nenhuma. Copie a pasta e use com Lua 5.1 ou LuaJIT:

```bash
lua -l luacrypt -e "print(luacrypt.sha256('test'))"
```

Ou rode os testes:

```bash
lua tests/run_tests.lua
```

## Dependencias

Zero. So Lua 5.1 (ou LuaJIT).

## Licenca

MIT © 2021-2022 Luiz Henrique Amaral Soares
