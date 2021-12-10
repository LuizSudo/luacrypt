-- rsa.lua - RSA basico implementado em Lua puro
-- So pra aprendizado, NAO usar em producao!!!
-- Depende do bignum.lua pra aritmetica de precisao arbitraria
--
-- Referencia: PKCS#1 v2.2 (mas implementacao propria, nao certificada)
-- TODO: isso provavelmente tem side-channel attacks pra todo lado

local bitwise = require("src.utils.bitwise")
local bignum = require("src.rsa.bignum")
local bytes = require("src.utils.bytes")

local rsa = {}

-- ===================================================================
-- Utilitarios internos
-- ===================================================================

-- Converte um bignum pra bytes do tamanho exato (pra caber na chave)
local function bn_to_bytes_fixed(n, k)
  local raw = bignum.to_bytes(n)
  if #raw < k then
    raw = string.rep("\x00", k - #raw) .. raw
  end
  return raw
end

-- ===================================================================
-- PKCS#1 v1.5 padding (tipo 2 - pra encrypt)
-- ===================================================================

-- Nao e OAEP, eu sei. PKCS#1 v1.5 ja tem vulnerabilidade conhecida
-- (Bleichenbacher attack), mas pra aprender serve.
local function pkcs1_v15_pad(msg_bytes, k)
  -- k = tamanho da chave em bytes (modulus)
  local msg_len = #msg_bytes
  local max_msg = k - 11

  if msg_len > max_msg then
    error("mensagem muito longa pra essa chave (max " .. max_msg .. " bytes)")
  end

  local ps_len = k - 3 - msg_len
  local ps = {}
  for i = 1, ps_len do
    -- gera byte aleatorio nao-zero
    local b
    repeat
      b = math.random(1, 255)
    until b ~= 0
    ps[i] = string.char(b)
  end

  return "\x00\x02" .. table.concat(ps) .. "\x00" .. msg_bytes
end

-- Remove padding PKCS#1 v1.5 tipo 2
local function pkcs1_v15_unpad(padded)
  if #padded < 11 then
    error("padding invalido: bloco muito curto")
  end
  if padded:byte(1) ~= 0x00 or padded:byte(2) ~= 0x02 then
    error("padding invalido: magic bytes errados")
  end

  -- procura o separador 0x00 depois do PS
  local sep = 3
  while sep <= #padded do
    if padded:byte(sep) == 0x00 then
      break
    end
    sep = sep + 1
  end

  if sep >= #padded then
    error("padding invalido: separador nao encontrado")
  end

  local ps_len = sep - 3
  if ps_len < 8 then
    error("padding invalido: PS muito curto (min 8)")
  end

  return padded:sub(sep + 1)
end

-- ===================================================================
-- PKCS#1 v1.5 padding (tipo 1 - pra signature)
-- ===================================================================

local function pkcs1_v15_sign_pad(msg_bytes, k)
  local msg_len = #msg_bytes
  local max_msg = k - 11

  if msg_len > max_msg then
    error("mensagem muito longa pra essa chave (max " .. max_msg .. " bytes)")
  end

  local ps_len = k - 3 - msg_len
  local ps = string.rep("\xFF", ps_len)
  return "\x00\x01" .. ps .. "\x00" .. msg_bytes
end

local function pkcs1_v15_sign_unpad(padded)
  if #padded < 11 then
    error("padding invalido: bloco muito curto")
  end
  if padded:byte(1) ~= 0x00 or padded:byte(2) ~= 0x01 then
    error("padding invalido: magic bytes errados (tipo 1)")
  end

  local sep = 3
  while sep <= #padded do
    if padded:byte(sep) == 0x00 then
      break
    end
    if padded:byte(sep) ~= 0xFF then
      error("padding invalido: PS deve ser 0xFF")
    end
    sep = sep + 1
  end

  if sep >= #padded then
    error("padding invalido: separador nao encontrado")
  end

  local ps_len = sep - 3
  if ps_len < 8 then
    error("padding invalido: PS muito curto (min 8)")
  end

  return padded:sub(sep + 1)
end

-- ===================================================================
-- Geracao de chaves
-- ===================================================================

-- Gera um numero primo de 'bits' bits
-- funcao de geracao de primos pode demorar, especialmente pra bits > 512
local function generate_prime(bits)
  -- Tenta primos pequenos pra filtrar candidatos rapidamente
  local small_primes = {3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53,
                        59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109,
                        113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173,
                        179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233,
                        239, 241, 251}

  local attempts = 0
  local zero = { digits = {0}, neg = false }

  while true do
    local candidate = bignum.random_bits(bits)
    -- garante que e impar (usando OR pra nao overflow)
    candidate.digits[1] = bitwise.bor(candidate.digits[1], 1)

    -- garante que os 2 bits mais significativos tao setados
    -- (pra evitar que a fatoracao seja muito facil)
    local top_idx = math.ceil(bits / 16)
    local top_bit = (bits - 1) % 16
    candidate.digits[top_idx] = bitwise.bor(candidate.digits[top_idx], 2 ^ top_bit)
    if top_bit > 0 then
      candidate.digits[top_idx] = bitwise.bor(candidate.digits[top_idx], 2 ^ (top_bit - 1))
    end

    attempts = attempts + 1
    if attempts % 50 == 0 then
      -- print("debug: tentando primo... " .. attempts .. " tentativas, " .. bits .. " bits")
    end

    -- Teste rapido de divisibilidade por primos pequenos
    local passou_small = true
    for _, sp in ipairs(small_primes) do
      local _, rem = bignum.div_mod(candidate, { digits = {sp}, neg = false })
      if rem.digits[1] == 0 then
        passou_small = false
        break
      end
    end

    if passou_small then
      if bignum.is_prime(candidate, 12) then
        -- print("debug: primo encontrado apos " .. attempts .. " tentativas")
        -- TODO: isso pode ser lento, mas funciona (eventualmente)
        return candidate
      end
    end
  end
end

-- Gera um par de chaves RSA
-- bits: tamanho da chave (ex: 512, 1024, 2048)
-- Retorna:
--   { public = { n, e }, private = { n, d, p, q, dp, dq, qinv } }
-- AVISO: so funciona pra chaves pequenas (512 bits) por enquanto
function rsa.generate_keypair(bits)
  if bits < 32 then
    error("chave muito pequena, minimo 32 bits")
  end
  if bits > 1024 then
    -- TODO: isso vai demorar MUITO, talvez dias
    print("AVISO: geracao de chave de " .. bits .. " bits pode demorar horas!")
  end

  local p_bits = math.ceil(bits / 2)
  local q_bits = bits - p_bits

  -- print("debug: gerando primo p (" .. p_bits .. " bits)...")
  local p = generate_prime(p_bits)
  -- print("debug: gerando primo q (" .. q_bits .. " bits)...")
  local q = generate_prime(q_bits)

  -- Garante que p ~= q
  -- (se forem iguais, n = p^2 e a fatoracao e trivial)
  local tries = 0
  while bignum.compare(p, q) == 0 do
    -- print("debug: p == q, gerando outro q...")
    q = generate_prime(q_bits)
    tries = tries + 1
    if tries > 10 then
      error("nao consegui gerar p != q, algo muito errado")
    end
  end

  -- Garante que p > q (pro CRT ficar mais padrao)
  -- (nao e estritamente necessario, mas ajuda)
  if bignum.compare(p, q) < 0 then
    p, q = q, p
  end

  local n = bignum.mul(p, q)

  local one = { digits = {1}, neg = false }
  local p_minus_1 = bignum.sub(p, one)
  local q_minus_1 = bignum.sub(q, one)
  local phi = bignum.mul(p_minus_1, q_minus_1)

  -- Expoente publico: 65537 (Fermat prime, comum e seguro)
  local e = { digits = {65537}, neg = false }

  -- Verifica se gcd(e, phi) == 1
  -- Normalmente eh, mas so pra garantir
  local g = bignum.gcd(e, phi)
  if bignum.compare(g, one) ~= 0 then
    -- Isso e raro, mas pode acontecer se phi for multiplo de 65537
    error("e e phi nao sao coprimos, tente novamente")
  end

  -- Expoente privado
  local d = bignum.mod_inv(e, phi)

  -- Parametros CRT (Chinese Remainder Theorem) pra acelerar decryption
  -- dp = d mod (p-1)
  -- dq = d mod (q-1)
  -- qinv = q^(-1) mod p
  local dp = bignum.mod(d, p_minus_1)
  local dq = bignum.mod(d, q_minus_1)
  local qinv = bignum.mod_inv(q, p)

  return {
    public = { n = n, e = e },
    private = {
      n = n,
      d = d,
      p = p,
      q = q,
      dp = dp,
      dq = dq,
      qinv = qinv
    }
  }
end

-- ===================================================================
-- RSA encryption/decryption
-- ===================================================================

-- encrypt: cifra uma mensagem (string) com a chave publica
-- pub_key: { n, e }
-- message: string (bytes)
-- Retorna: bytes cifrados
function rsa.encrypt(pub_key, message)
  local k = #bignum.to_bytes(pub_key.n)

  -- Aplica padding PKCS#1 v1.5
  local padded = pkcs1_v15_pad(message, k)

  -- Converte pra bignum
  local m = bignum.from_bytes(padded)

  -- Verifica se m < n (deveria ser, com padding)
  if bignum.compare(m, pub_key.n) >= 0 then
    error("mensagem maior que o modulo (isso nao devia acontecer com padding)")
  end

  -- c = m^e mod n
  local c = bignum.mod_pow(m, pub_key.e, pub_key.n)

  -- Converte de volta pra bytes (tamanho fixo = k)
  return bn_to_bytes_fixed(c, k)
end

-- decrypt: decifra um ciphertext com a chave privada
-- priv_key: { n, d } ou { n, d, p, q, dp, dq, qinv }
-- ciphertext: string (bytes)
-- Retorna: mensagem original (string)
function rsa.decrypt(priv_key, ciphertext)
  local k = #bignum.to_bytes(priv_key.n)

  local c = bignum.from_bytes(ciphertext)

  local m

  -- Usa CRT se disponivel (mais rapido)
  if priv_key.dp and priv_key.dq and priv_key.qinv then
    -- m1 = c^dp mod p
    local m1 = bignum.mod_pow(c, priv_key.dp, priv_key.p)

    -- m2 = c^dq mod q
    local m2 = bignum.mod_pow(c, priv_key.dq, priv_key.q)

    -- h = (m1 - m2) * qinv mod p
    local diff = bignum.sub(m1, m2)
    -- diff pode ser negativo, ajusta
    if diff.neg then
      diff = bignum.add(diff, priv_key.p)
    end
    local h = bignum.mod_mul(diff, priv_key.qinv, priv_key.p)

    -- m = m2 + q * h
    m = bignum.add(m2, bignum.mul(priv_key.q, h))
  else
    -- Decrypt direto (sem CRT, mais lento)
    -- m = c^d mod n
    m = bignum.mod_pow(c, priv_key.d, priv_key.n)
  end

  -- Converte pra bytes e remove padding
  local padded = bn_to_bytes_fixed(m, k)
  return pkcs1_v15_unpad(padded)
end

-- ===================================================================
-- RSA sign/verify (basico)
-- ===================================================================

-- sign: assina uma mensagem com a chave privada
-- priv_key: { n, d } ou com CRT
-- message: string (bytes)
-- Retorna: assinatura (bytes)
-- AVISO: nao tem hash! Isso e apenas para aprendizado.
-- Em producao, voce DEVE hashear a mensagem antes de assinar.
function rsa.sign(priv_key, message)
  local k = #bignum.to_bytes(priv_key.n)

  -- Aplica padding PKCS#1 v1.5 tipo 1 (pra signature)
  local padded = pkcs1_v15_sign_pad(message, k)

  local m = bignum.from_bytes(padded)

  if bignum.compare(m, priv_key.n) >= 0 then
    error("mensagem maior que o modulo")
  end

  -- signature = m^d mod n
  local sig = bignum.mod_pow(m, priv_key.d, priv_key.n)

  return bn_to_bytes_fixed(sig, k)
end

-- verify: verifica uma assinatura
-- pub_key: { n, e }
-- message: string (bytes)
-- signature: string (bytes)
-- Retorna: true se a assinatura e valida, false caso contrario
-- TODO: isso nao faz hash, entao so funciona pra mensagens pequenas
function rsa.verify(pub_key, message, signature)
  local k = #bignum.to_bytes(pub_key.n)

  local sig = bignum.from_bytes(signature)

  -- m' = sig^e mod n
  local m_prime = bignum.mod_pow(sig, pub_key.e, pub_key.n)

  -- Converte pra bytes e remove padding
  local padded_prime = bn_to_bytes_fixed(m_prime, k)

  local ok, recovered = pcall(pkcs1_v15_sign_unpad, padded_prime)
  if not ok then
    return false
  end

  return recovered == message
end

return rsa
