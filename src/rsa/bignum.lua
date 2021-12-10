-- bignum.lua - aritmetica de precisao arbitraria em Lua puro
-- Implementacao educacional, nada eficiente. So pra aprender mesmo.
-- Usa base 2^16 (cada digito e 0-65535), LSB first.
-- Suporte basico a numeros negativos (pro extended Euclidean algorithm)

local bitwise = require("src.utils.bitwise")
local bytes = require("src.utils.bytes")

local bignum = {}

local B = 65536  -- 2^16

-- -------------------------------------------------------------------
-- Helpers internos
-- -------------------------------------------------------------------

local function trim(n)
  while #n.digits > 1 and n.digits[#n.digits] == 0 do
    table.remove(n.digits)
  end
end

local function copy(n)
  local res = { digits = {}, neg = n.neg }
  for i = 1, #n.digits do
    res.digits[i] = n.digits[i]
  end
  return res
end

local function is_zero(n)
  return #n.digits == 1 and n.digits[1] == 0
end

local function digit_val(n, i)
  return n.digits[i] or 0
end

-- Compara apenas a magnitude (ignora sinal)
local function cmp_mag(a, b)
  local la, lb = #a.digits, #b.digits
  if la > lb then return 1 end
  if la < lb then return -1 end
  for i = la, 1, -1 do
    if a.digits[i] > b.digits[i] then return 1 end
    if a.digits[i] < b.digits[i] then return -1 end
  end
  return 0
end

-- Soma magnitudes (a, b >= 0)
local function add_mag(a, b)
  local res = { digits = {}, neg = false }
  local carry = 0
  local n = math.max(#a.digits, #b.digits)
  for i = 1, n do
    local s = digit_val(a, i) + digit_val(b, i) + carry
    res.digits[i] = s % B
    carry = math.floor(s / B)
  end
  if carry > 0 then
    res.digits[n + 1] = carry
  end
  return res
end

-- Subtrai magnitudes (a >= b >= 0)
local function sub_mag(a, b)
  local res = { digits = {}, neg = false }
  local borrow = 0
  local n = math.max(#a.digits, #b.digits)
  for i = 1, n do
    local da = digit_val(a, i)
    local db = digit_val(b, i) + borrow
    if da >= db then
      res.digits[i] = da - db
      borrow = 0
    else
      res.digits[i] = da + B - db
      borrow = 1
    end
  end
  trim(res)
  return res
end

-- Retorna a posicao do bit mais significativo (0-indexed)
-- Soh funciona pra numeros positivos
local function msb_pos(n)
  if is_zero(n) then return 0 end
  local top = n.digits[#n.digits]
  local pos = (#n.digits - 1) * 16
  local t = top
  while t > 0 do
    t = math.floor(t / 2)
    pos = pos + 1
  end
  return pos - 1
end

-- Pega o bit na posicao i (0 = LSB)
local function get_bit(n, i)
  local idx = math.floor(i / 16) + 1
  local bit = i % 16
  local d = n.digits[idx]
  if not d then return 0 end
  return math.floor(d / (2 ^ bit)) % 2
end

-- Seta o bit na posicao i (usado na divisao binaria)
-- Cada bit e setado no maximo uma vez, entao carry nunca acontece
local function set_bit(n, i)
  local idx = math.floor(i / 16) + 1
  local bit = i % 16
  n.digits[idx] = (n.digits[idx] or 0) + (2 ^ bit)
end

-- -------------------------------------------------------------------
-- API publica
-- -------------------------------------------------------------------

-- from_string: converte string decimal pra bignum
function bignum.from_string(s)
  local neg = false
  local start = 1
  if s:sub(1, 1) == '-' then
    neg = true
    start = 2
  end
  local res = { digits = {0}, neg = false }
  local ten = { digits = {10}, neg = false }
  for i = start, #s do
    local c = s:sub(i, i)
    if c >= '0' and c <= '9' then
      local d = tonumber(c)
      res = bignum.add(bignum.mul(res, ten), { digits = {d}, neg = false })
    end
  end
  res.neg = neg and not is_zero(res)
  return res
end

-- to_string: converte bignum pra string decimal
-- TODO: isso e bem lento pra numeros grandes. Precisaria de algo melhor.
function bignum.to_string(n)
  if is_zero(n) then return "0" end
  local temp = copy(n)
  temp.neg = false  -- trabalha com magnitude
  local ten = { digits = {10}, neg = false }
  local chars = {}
  local zero = { digits = {0}, neg = false }
  while cmp_mag(temp, zero) > 0 do
    local rem
    temp, rem = bignum.div_mod(temp, ten)
    table.insert(chars, 1, string.char(string.byte('0') + rem.digits[1]))
  end
  if n.neg then
    table.insert(chars, 1, '-')
  end
  return table.concat(chars)
end

-- from_hex: converte hex string pra bignum
function bignum.from_hex(s)
  s = s:gsub("^0x", ""):gsub("%s+", "")
  if #s == 0 then return { digits = {0}, neg = false } end
  local res = { digits = {0}, neg = false }
  for i = 1, #s do
    local c = s:sub(i, i)
    local d = tonumber(c, 16)
    res = bignum.add(
      bignum.mul(res, { digits = {16}, neg = false }),
      { digits = {d}, neg = false }
    )
  end
  return res
end

-- to_hex: converte bignum pra hex string
function bignum.to_hex(n)
  return bytes.to_hex(bignum.to_bytes(n))
end

-- from_bytes: big-endian bytes pra bignum
function bignum.from_bytes(s)
  local res = { digits = {0}, neg = false }
  local mul_256 = { digits = {256}, neg = false }
  for i = 1, #s do
    local byte = string.byte(s, i)
    res = bignum.add(bignum.mul(res, mul_256), { digits = {byte}, neg = false })
  end
  return res
end

-- zero helper pra evitar criar zeros toda hora
local zero_cache
local function zero()
  if not zero_cache then
    zero_cache = { digits = {0}, neg = false }
  end
  return zero_cache
end

-- to_bytes: bignum pra big-endian bytes
function bignum.to_bytes(n)
  if is_zero(n) then return "\x00" end
  local temp = copy(n)
  temp.neg = false
  local mul_256 = { digits = {256}, neg = false }
  local result_bytes = {}
  while cmp_mag(temp, zero()) > 0 do
    local rem
    temp, rem = bignum.div_mod(temp, mul_256)
    table.insert(result_bytes, 1, string.char(rem.digits[1]))
  end
  return table.concat(result_bytes)
end

-- compare: retorna -1, 0, ou 1
function bignum.compare(a, b)
  local za, zb = is_zero(a), is_zero(b)
  if za and zb then return 0 end
  if za then return b.neg and 1 or -1 end
  if zb then return a.neg and -1 or 1 end

  if a.neg ~= b.neg then
    if a.neg then return -1 end
    return 1
  end

  local cmp = cmp_mag(a, b)
  if a.neg then
    return -cmp
  end
  return cmp
end

-- add: soma com suporte a sinal
function bignum.add(a, b)
  if a.neg == b.neg then
    local res = add_mag(a, b)
    res.neg = a.neg and not is_zero(res)
    return res
  end
  -- sinais diferentes: subtrai o menor do maior
  local cmp = cmp_mag(a, b)
  if cmp == 0 then
    return { digits = {0}, neg = false }
  end
  local res
  if cmp > 0 then
    res = sub_mag(a, b)
    res.neg = a.neg and not is_zero(res)
  else
    res = sub_mag(b, a)
    res.neg = b.neg and not is_zero(res)
  end
  return res
end

-- sub: subtracao (a - b) com suporte a sinal
function bignum.sub(a, b)
  local neg_b = copy(b)
  neg_b.neg = not b.neg
  return bignum.add(a, neg_b)
end

-- mul: multiplicacao
-- TODO: implementar Karatsuba pra numeros grandes, mas por enquanto
-- schoolbook O(n*m) mesmo. So funciona pra chaves pequenas.
function bignum.mul(a, b)
  local res = { digits = {}, neg = false }
  for i = 1, #a.digits do
    local carry = 0
    for j = 1, #b.digits do
      local idx = i + j - 1
      local prod = (a.digits[i] * b.digits[j]) + (res.digits[idx] or 0) + carry
      res.digits[idx] = prod % B
      carry = math.floor(prod / B)
    end
    if carry > 0 then
      res.digits[i + #b.digits] = (res.digits[i + #b.digits] or 0) + carry
    end
  end
  res.neg = (a.neg ~= b.neg) and (cmp_mag(res, zero()) ~= 0)
  trim(res)
  return res
end

-- div_mod: divisao binaria (shift-and-subtract)
-- Retorna { quotient, remainder }
-- So funciona pra numeros positivos
-- TODO: isso e MUITO lento pra numeros grandes. O(n^2) nos bits.
-- So funciona pra chaves pequenas (512 bits no maximo)
function bignum.div_mod(a, b)
  if is_zero(b) then
    error("div_mod: divisao por zero")
  end

  local cmp = cmp_mag(a, b)
  if cmp < 0 then
    return { digits = {0}, neg = false }, copy(a)
  end
  if cmp == 0 then
    return { digits = {1}, neg = false }, { digits = {0}, neg = false }
  end

  -- otimizacao: se divisor tem so 1 digito, usa algoritmo O(n) normal
  -- isso acelera muito as conversoes e testes de divisibilidade
  if #b.digits == 1 then
    local divisor = b.digits[1]
    local q = { digits = {}, neg = false }
    local rem = 0
    for i = #a.digits, 1, -1 do
      local cur = rem * B + a.digits[i]
      q.digits[i] = math.floor(cur / divisor)
      rem = cur % divisor
    end
    trim(q)
    return q, { digits = {rem}, neg = false }
  end

  -- Algoritmo de divisao binaria: pra cada bit do MSB ate 0,
  -- shift left no remainder, pega o bit do dividendo,
  -- e se remainder >= divisor, subtrai e seta o bit do quociente
  local msb = msb_pos(a)
  local q = { digits = {}, neg = false }
  local r = { digits = {0}, neg = false }
  local b_copy = copy(b)

  for i = msb, 0, -1 do
    -- shift left r por 1
    local shifted = { digits = {}, neg = false }
    local carry = 0
    for j = 1, #r.digits do
      local v = r.digits[j] * 2 + carry
      shifted.digits[j] = v % B
      carry = math.floor(v / B)
    end
    if carry > 0 then
      shifted.digits[#shifted.digits + 1] = carry
    end
    r = shifted

    -- poe o bit i do a no LSB de r
    if get_bit(a, i) == 1 then
      r.digits[1] = r.digits[1] + 1
      -- propaga carry se necessario
      local j = 1
      while r.digits[j] and r.digits[j] >= B do
        r.digits[j] = r.digits[j] - B
        j = j + 1
        r.digits[j] = (r.digits[j] or 0) + 1
      end
    end

    trim(r)

    -- se r >= b, subtrai e seta bit do quociente
    if cmp_mag(r, b_copy) >= 0 then
      r = sub_mag(r, b_copy)
      set_bit(q, i)
    end
  end

  trim(q)
  trim(r)
  return q, r
end

-- mod: resto de divisao
function bignum.mod(a, m)
  local _, rem = bignum.div_mod(a, m)
  return rem
end

-- mod_mul: multiplicacao modular
-- So funciona pra numeros positivos
function bignum.mod_mul(a, b, m)
  local prod = bignum.mul(a, b)
  return bignum.mod(prod, m)
end

-- mod_pow: exponenciacao modular (square-and-multiply)
-- Algoritmo classico: percorre os bits do expoente do LSB ao MSB
function bignum.mod_pow(base, exp, m)
  local result = { digits = {1}, neg = false }
  local b = bignum.mod(base, m)
  local e = copy(exp)
  e.neg = false

  local top = msb_pos(e)
  for i = 0, top do
    if get_bit(e, i) == 1 then
      result = bignum.mod_mul(result, b, m)
    end
    b = bignum.mod_mul(b, b, m)
  end

  return result
end

-- gcd: maximo divisor comum (algoritmo de Euclides)
function bignum.gcd(a, b)
  local x = copy(a); x.neg = false
  local y = copy(b); y.neg = false

  while cmp_mag(y, zero()) > 0 do
    local _, rem = bignum.div_mod(x, y)
    x = y
    y = rem
  end

  return x
end

-- mod_inv: inverso modular (algoritmo de Euclides estendido)
-- So funciona quando gcd(a, m) = 1
-- TODO: verificar se tem algum bug com numeros grandes
function bignum.mod_inv(a, m)
  local old_r = copy(m); old_r.neg = false
  local r = bignum.mod(a, m); r.neg = false
  local old_s = { digits = {1}, neg = false }
  local s = { digits = {0}, neg = false }

  while cmp_mag(r, zero()) > 0 do
    local q, _ = bignum.div_mod(old_r, r)

    local new_r = bignum.sub(old_r, bignum.mul(q, r))
    local new_s = bignum.sub(old_s, bignum.mul(q, s))

    old_r = r; r = new_r
    old_s = s; s = new_s
  end

  -- old_r deve ser 1 (gcd = 1)
  if cmp_mag(old_r, { digits = {1}, neg = false }) ~= 0 then
    error("mod_inv: " .. bignum.to_string(a) .. " nao tem inverso mod " .. bignum.to_string(m))
  end

  -- old_s tem o inverso (pode ser negativo, ajusta)
  if old_s.neg then
    old_s = bignum.add(old_s, m)
  end

  return bignum.mod(old_s, m)
end

-- Miller-Rabin primality test
-- rounds: numero de testemunhas (default 20)
-- nao sei se o primality test ta confiavel, parece funcionar pros casos pequenos
function bignum.is_prime(n, rounds)
  rounds = rounds or 20

  -- casos pequenos
  local two = { digits = {2}, neg = false }
  local three = { digits = {3}, neg = false }
  if cmp_mag(n, two) < 0 then return false end
  if cmp_mag(n, two) == 0 then return true end
  if cmp_mag(n, three) == 0 then return true end
  if n.digits[1] % 2 == 0 then return false end

  local one = { digits = {1}, neg = false }

  -- escreve n-1 = 2^s * d (d impar)
  local n_minus_1 = bignum.sub(n, one)
  local s = 0
  local d = copy(n_minus_1)
  d.neg = false
  while d.digits[1] % 2 == 0 do
    local rem
    d, rem = bignum.div_mod(d, two)
    s = s + 1
  end

  -- testemunhas: primeiros numeros primos
  -- TODO: isso pode ser insuficiente pra numeros muito grandes
  local witnesses = {2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71}

  for i = 1, math.min(rounds, #witnesses) do
    local a = { digits = {witnesses[i]}, neg = false }
    if cmp_mag(a, n_minus_1) >= 0 then break end

    local x = bignum.mod_pow(a, d, n)
    if cmp_mag(x, one) == 0 or cmp_mag(x, n_minus_1) == 0 then
      -- provavelmente primo, vai pra proxima testemunha
    else
      local composto = true
      for _ = 1, s - 1 do
        x = bignum.mod_mul(x, x, n)
        if cmp_mag(x, n_minus_1) == 0 then
          composto = false
          break
        end
      end
      if composto then
        return false
      end
    end
  end

  return true
end

-- random_bits: gera numero aleatorio com numero especifico de bits
-- O numero gerado tem exatamente 'bits' bits (MSB = 1)
-- math.random precisa ser inicializado com seed antes de usar!
function bignum.random_bits(bits)
  local num_digits = math.ceil(bits / 16)
  local res = { digits = {}, neg = false }

  for i = 1, num_digits do
    res.digits[i] = math.random(0, 65535)
  end

  -- zera bits acima do necessario
  local extra = bits % 16
  if extra > 0 then
    local mask = 2 ^ extra - 1
    res.digits[num_digits] = bitwise.band(res.digits[num_digits], mask)
  end

  -- seta o MSB pra garantir que tem exatamente 'bits' bits
  -- nao precisa de carry pq apos o masking o bit superior ta livre
  local msb = bits - 1
  local digit_idx = math.floor(msb / 16) + 1
  local bit_idx = msb % 16
  res.digits[digit_idx] = bitwise.bor(res.digits[digit_idx], 2 ^ bit_idx)

  return res
end

-- random_range: gera numero aleatorio em [min, max]
-- Usa rejection sampling (pode demorar se o range for pequeno)
function bignum.random_range(min_val, max_val)
  local range = bignum.sub(max_val, min_val)
  range.neg = false

  if is_zero(range) then
    return copy(min_val)
  end

  local bits = msb_pos(range) + 1

  while true do
    local r = bignum.random_bits(bits)
    if cmp_mag(r, range) <= 0 then
      return bignum.add(min_val, r)
    end
  end
end

return bignum
