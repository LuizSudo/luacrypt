-- AES core implementation
-- Suporta AES-128, AES-192 e AES-256 (pelo menos tenta)
-- Baseado na FIPS 197 e em varios tutoriais que achei na internet
-- nao sei se o MixColumns ta 100% certo, testar depois

local bitwise = require("src.utils.bitwise")
local sbox = require("src.aes.sbox")

local aes = {}

-- Tabelas de multiplicacao no GF(2^8)
-- Usei as formulas da Wikipedia, espero que esteja certo

local function xtime(a)
  -- multiplica por x (2) no GF(2^8)
  -- so funciona pra bytes (0-255)
  local r = bitwise.lshift(a, 1)
  if bitwise.band(a, 0x80) ~= 0 then
    r = bitwise.bxor(r, 0x1B)
  end
  return bitwise.band(r, 0xFF)
end

--[[
local function gf_mul(a, b)
  -- multiplicacao generica em GF(2^8)
  -- nao usada diretamente, mas deixei aqui pra debug
  local r = 0
  for _ = 1, 8 do
    if bitwise.band(b, 1) ~= 0 then
      r = bitwise.bxor(r, a)
    end
    a = xtime(a)
    b = bitwise.rshift(b, 1)
  end
  return r
end
--]]

-- Helpers pra mexer com words (32 bits)

local function bytes_to_word(b1, b2, b3, b4)
  return bitwise.bytes_to_u32(b1, b2, b3, b4)
end

local function word_to_bytes(w)
  return bitwise.u32_to_bytes(w)
end

-- SubWord: aplica S-Box em cada byte de uma word
local function sub_word(w)
  local s = sbox.sbox
  local b1 = s[bitwise.get_byte(w, 3)]
  local b2 = s[bitwise.get_byte(w, 2)]
  local b3 = s[bitwise.get_byte(w, 1)]
  local b4 = s[bitwise.get_byte(w, 0)]
  return bytes_to_word(b1, b2, b3, b4)
end

-- RotWord: rotaciona word 1 byte pra esquerda
local function rot_word(w)
  -- [a0,a1,a2,a3] -> [a1,a2,a3,a0]
  local a0 = bitwise.get_byte(w, 3)
  local a1 = bitwise.get_byte(w, 2)
  local a2 = bitwise.get_byte(w, 1)
  local a3 = bitwise.get_byte(w, 0)
  return bytes_to_word(a1, a2, a3, a0)
end

-- Key expansion (expansao da chave)
-- Gera round keys a partir da chave original
-- Nk = numero de words na chave (4, 6, ou 8)
-- Nb = 4 (tamanho do bloco em words)
-- Nr = Nk + 6 (numero de rounds)

local function key_expansion(key)
  local key_len = #key
  assert(key_len == 16 or key_len == 24 or key_len == 32,
    "key deve ter 16, 24 ou 32 bytes")

  local Nk = key_len / 4
  local Nb = 4
  local Nr = Nk + 6
  local total_words = Nb * (Nr + 1)

  -- print("Nk=", Nk, "Nr=", Nr, "total_words=", total_words)

  local w = {}  -- 0-indexed pra ficar igual a FIPS 197

  -- Copia os primeiros Nk words direto da chave
  for i = 0, Nk - 1 do
    local off = i * 4 + 1
    w[i] = bytes_to_word(
      string.byte(key, off),
      string.byte(key, off + 1),
      string.byte(key, off + 2),
      string.byte(key, off + 3)
    )
  end

  -- Expande o resto
  for i = Nk, total_words - 1 do
    local temp = w[i - 1]
    if i % Nk == 0 then
      temp = bitwise.bxor(sub_word(rot_word(temp)), bitwise.lshift(sbox.rcon[i / Nk], 24))
    elseif Nk > 6 and i % Nk == 4 then
      -- So pra AES-256: mais um SubWord no meio do ciclo
      temp = sub_word(temp)
    end
    w[i] = bitwise.bxor(w[i - Nk], temp)
  end

  -- Converte as words pra bytes (round keys)
  -- round_keys[round * 16 + 1 .. (round+1) * 16]
  local round_keys = {}
  for i = 0, total_words - 1 do
    local off = i * 4 + 1
    local bs = word_to_bytes(w[i])
    round_keys[off]     = string.byte(bs, 1)
    round_keys[off + 1] = string.byte(bs, 2)
    round_keys[off + 2] = string.byte(bs, 3)
    round_keys[off + 3] = string.byte(bs, 4)
  end

  return round_keys, Nb, Nr
end

-- Operacoes do AES

-- S-Box substitution (SubBytes)
local function sub_bytes(state)
  local sb = sbox.sbox
  for i = 1, 16 do
    state[i] = sb[state[i]]
  end
end

-- Inverse SubBytes
local function inv_sub_bytes(state)
  local isb = sbox.inv_sbox
  for i = 1, 16 do
    state[i] = isb[state[i]]
  end
end

-- ShiftRows: deslocamento circular das linhas
-- O state é column-major: state[row + 4*col]
-- Linha 0: indices 1, 5, 9, 13  (shift 0)
-- Linha 1: indices 2, 6, 10, 14 (shift 1)
-- Linha 2: indices 3, 7, 11, 15 (shift 2)
-- Linha 3: indices 4, 8, 12, 16 (shift 3)
local function shift_rows(state)
  -- Row 1: left rotate by 1
  state[2], state[6], state[10], state[14] =
    state[6], state[10], state[14], state[2]

  -- Row 2: left rotate by 2
  state[3], state[7], state[11], state[15] =
    state[11], state[15], state[3], state[7]

  -- Row 3: left rotate by 3 (right rotate by 1)
  state[4], state[8], state[12], state[16] =
    state[16], state[4], state[8], state[12]
end

-- Inverse ShiftRows
local function inv_shift_rows(state)
  -- Row 1: right rotate by 1
  state[2], state[6], state[10], state[14] =
    state[14], state[2], state[6], state[10]

  -- Row 2: right rotate by 2 (mesmo que left rotate by 2)
  state[3], state[7], state[11], state[15] =
    state[11], state[15], state[3], state[7]

  -- Row 3: right rotate by 3 (left rotate by 1)
  state[4], state[8], state[12], state[16] =
    state[8], state[12], state[16], state[4]
end

-- MixColumns: multiplica cada coluna pela matriz AES
-- matrix = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
local function mix_columns(state)
  for c = 0, 3 do
    local off = c * 4 + 1
    local a0, a1, a2, a3 = state[off], state[off+1], state[off+2], state[off+3]

    -- b0 = 2*a0 + 3*a1 + a2 + a3
    -- b1 = a0 + 2*a1 + 3*a2 + a3
    -- b2 = a0 + a1 + 2*a2 + 3*a3
    -- b3 = 3*a0 + a1 + a2 + 2*a3
    state[off]     = bitwise.bxor(xtime(a0), bitwise.bxor(xtime(a1), bitwise.bxor(a1, bitwise.bxor(a2, a3))))
    state[off + 1] = bitwise.bxor(a0, bitwise.bxor(xtime(a1), bitwise.bxor(xtime(a2), bitwise.bxor(a2, a3))))
    state[off + 2] = bitwise.bxor(a0, bitwise.bxor(a1, bitwise.bxor(xtime(a2), bitwise.bxor(xtime(a3), a3))))
    state[off + 3] = bitwise.bxor(xtime(a0), bitwise.bxor(a0, bitwise.bxor(a1, bitwise.bxor(a2, xtime(a3)))))
  end
end

-- nao sei se o InvMixColumns ta certo, conferir depois
-- matrix = [[14,11,13,9],[9,14,11,13],[13,9,14,11],[11,13,9,14]]
local function inv_mix_columns(state)
  for c = 0, 3 do
    local off = c * 4 + 1
    local a0, a1, a2, a3 = state[off], state[off+1], state[off+2], state[off+3]

    -- Pre-computa xtime^1, xtime^2, xtime^3 pra nao repetir
    local xa0, xa1, xa2, xa3 = xtime(a0), xtime(a1), xtime(a2), xtime(a3)
    local x2a0, x2a1, x2a2, x2a3 = xtime(xa0), xtime(xa1), xtime(xa2), xtime(xa3)
    local x3a0, x3a1, x3a2, x3a3 = xtime(x2a0), xtime(x2a1), xtime(x2a2), xtime(x2a3)

    -- 14 = x^3 + x^2 + x, 11 = x^3 + x + 1, 13 = x^3 + x^2 + 1, 9 = x^3 + 1
    -- b0 = 14*a0 + 11*a1 + 13*a2 + 9*a3
    state[off]     = bitwise.bxor(
                       bitwise.bxor(x3a0, bitwise.bxor(x2a0, xa0)),
                       bitwise.bxor(
                         bitwise.bxor(x3a1, bitwise.bxor(xa1, a1)),
                         bitwise.bxor(
                           bitwise.bxor(x3a2, bitwise.bxor(x2a2, a2)),
                           bitwise.bxor(x3a3, a3)
                         )
                       )
                     )
    -- b1 = 9*a0 + 14*a1 + 11*a2 + 13*a3
    state[off + 1] = bitwise.bxor(
                       bitwise.bxor(x3a0, a0),
                       bitwise.bxor(
                         bitwise.bxor(x3a1, bitwise.bxor(x2a1, xa1)),
                         bitwise.bxor(
                           bitwise.bxor(x3a2, bitwise.bxor(xa2, a2)),
                           bitwise.bxor(x3a3, bitwise.bxor(x2a3, a3))
                         )
                       )
                     )
    -- b2 = 13*a0 + 9*a1 + 14*a2 + 11*a3
    state[off + 2] = bitwise.bxor(
                       bitwise.bxor(x3a0, bitwise.bxor(x2a0, a0)),
                       bitwise.bxor(
                         bitwise.bxor(x3a1, a1),
                         bitwise.bxor(
                           bitwise.bxor(x3a2, bitwise.bxor(x2a2, xa2)),
                           bitwise.bxor(x3a3, bitwise.bxor(xa3, a3))
                         )
                       )
                     )
    -- b3 = 11*a0 + 13*a1 + 9*a2 + 14*a3
    state[off + 3] = bitwise.bxor(
                       bitwise.bxor(x3a0, bitwise.bxor(xa0, a0)),
                       bitwise.bxor(
                         bitwise.bxor(x3a1, bitwise.bxor(x2a1, a1)),
                         bitwise.bxor(
                           bitwise.bxor(x3a2, a2),
                           bitwise.bxor(x3a3, bitwise.bxor(x2a3, xa3))
                         )
                       )
                     )
  end
end

-- AddRoundKey: XOR do state com a round key
local function add_round_key(state, rk, round)
  local off = round * 16 + 1
  for i = 1, 16 do
    state[i] = bitwise.bxor(state[i], rk[off + i - 1])
  end
end

-- Converte string de 16 bytes pro state (array column-major)
local function string_to_state(s)
  local st = {}
  for i = 1, 16 do
    st[i] = string.byte(s, i)
  end
  return st
end

-- Converte state de volta pra string de 16 bytes
local function state_to_string(st)
  local chars = {}
  for i = 1, 16 do
    chars[i] = string.char(st[i])
  end
  return table.concat(chars)
end

-- Criptografa um bloco (16 bytes)
local function encrypt_block(state, round_keys, Nr)
  add_round_key(state, round_keys, 0)

  for rnd = 1, Nr - 1 do
    sub_bytes(state)
    shift_rows(state)
    mix_columns(state)
    add_round_key(state, round_keys, rnd)
  end

  -- ultima rodada sem MixColumns
  sub_bytes(state)
  shift_rows(state)
  add_round_key(state, round_keys, Nr)
end

-- Descriptografa um bloco (16 bytes)
local function decrypt_block(state, round_keys, Nr)
  add_round_key(state, round_keys, Nr)

  for rnd = Nr - 1, 1, -1 do
    inv_shift_rows(state)
    inv_sub_bytes(state)
    add_round_key(state, round_keys, rnd)
    inv_mix_columns(state)
  end

  -- ultima rodada
  inv_shift_rows(state)
  inv_sub_bytes(state)
  add_round_key(state, round_keys, 0)
end

-- Cria um novo objeto AES
-- key: string binaria de 16, 24 ou 32 bytes
function aes.new(key)
  assert(type(key) == "string", "key precisa ser string")

  local round_keys, Nb, Nr = key_expansion(key)

  -- Tabela de multiplicacao pre-computada pro InvMixColumns
  -- TODO: fazer isso direito

  local obj = {}

  function obj:encrypt_block(block)
    assert(#block == 16, "block precisa ter 16 bytes")

    local state = string_to_state(block)
    encrypt_block(state, round_keys, Nr)
    return state_to_string(state)
  end

  function obj:decrypt_block(block)
    assert(#block == 16, "block precisa ter 16 bytes")

    local state = string_to_state(block)
    decrypt_block(state, round_keys, Nr)
    return state_to_string(state)
  end

  -- so funciona pra AES-128 por enquanto
  -- print("AES objeto criado, Nr=", Nr)

  return obj
end

return aes
