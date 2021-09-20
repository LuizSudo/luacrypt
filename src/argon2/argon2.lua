-- Argon2 -- KDF baseado em senha (RFC 9106)
-- Implementacao educacional, nao usar em producao
--
-- Isso e beeem complexo, entao a implementacao e simplificada.
-- O foco e entender o algoritmo, nao performance.

local bytes = require("src.utils.bytes")
local bitwise = require("src.utils.bitwise")
local blake2b = require("src.argon2.blake2b")

local argon2 = {}

-- Versao do Argon2
local ARGON2_VERSION = 0x13  -- version 0x13 (19 decimal)

-- Tipos
local ARGON2_I = 0  -- Argon2i (data-independent)
local ARGON2_D = 1  -- Argon2d (data-dependent)
local ARGON2_ID = 2 -- Argon2id (mixed)

-- Tamanho do bloco em bytes (1024 = 64 * 16 bytes = 128 palavras de 64 bits)
local BLOCK_SIZE = 1024

-- Gera o bloco inicial H0 usando BLAKE2b
-- Parametros: type, version, t_cost, m_cost, parallelism, pwd, salt, dkLen
local function initial_hash(type, version, t_cost, m_cost, p, pwd, salt, dkLen)
  -- Concatena todos os parametros no formato especificado pelo RFC
  local input = string.char(
    bitwise.get_byte(p, 3), bitwise.get_byte(p, 2), bitwise.get_byte(p, 1), bitwise.get_byte(p, 0),
    bitwise.get_byte(dkLen, 3), bitwise.get_byte(dkLen, 2), bitwise.get_byte(dkLen, 1), bitwise.get_byte(dkLen, 0),
    bitwise.get_byte(m_cost, 3), bitwise.get_byte(m_cost, 2), bitwise.get_byte(m_cost, 1), bitwise.get_byte(m_cost, 0),
    bitwise.get_byte(t_cost, 3), bitwise.get_byte(t_cost, 2), bitwise.get_byte(t_cost, 1), bitwise.get_byte(t_cost, 0),
    bitwise.get_byte(version, 3), bitwise.get_byte(version, 2), bitwise.get_byte(version, 1), bitwise.get_byte(version, 0),
    bitwise.get_byte(type, 3), bitwise.get_byte(type, 2), bitwise.get_byte(type, 1), bitwise.get_byte(type, 0)
  ) .. bytes.u32_to_bytes(#pwd)
    .. pwd
    .. bytes.u32_to_bytes(#salt)
    .. salt

  return blake2b.blake2b(input, 64)
end

-- Funcao de compressao G do Argon2 (simplificada)
-- Recebe dois blocos de 1024 bytes, retorna um bloco de 1024 bytes
local function G_block(X, Y)
  -- Versao simplificada: G(X, Y) = BLAKE2b(X XOR Y) XOR X XOR Y
  local XY = bytes.xor(X, Y)
  local hash = blake2b.blake2b(XY, 64)
  -- Expande o hash de 64 bytes pra 1024 bytes repetindo
  local expanded = hash
  while #expanded < 1024 do
    expanded = expanded .. hash
  end
  expanded = bytes.sub(expanded, 1, 1024)
  return bytes.xor(bytes.xor(expanded, X), Y)
end

-- Preenche a memoria inicial com blocos
local function fill_memory(memory, H0, m_cost, p)
  local segment_size = math.floor(m_cost / (p * 4))
  local lane_size = segment_size * 4

  for l = 0, p - 1 do
    for s = 0, 3 do
      for i = 0, segment_size - 1 do
        local block_idx = l * lane_size + s * segment_size + i

        if s == 0 and i == 0 then
          -- Primeiro bloco da primeira fatia: expande H0 pra 1024 bytes
          local expanded = H0
          while #expanded < 1024 do expanded = expanded .. H0 end
          memory[block_idx + 1] = bytes.sub(expanded, 1, 1024)
        elseif s == 0 and i == 1 then
          -- Segundo bloco
          local input = H0 .. bytes.u32_to_bytes(block_idx)
          local hash = blake2b.blake2b(input, 64)
          local expanded = hash
          while #expanded < 1024 do expanded = expanded .. hash end
          memory[block_idx + 1] = bytes.sub(expanded, 1, 1024)
        else
          -- Demais blocos: G(prev, ref)
          local prev = memory[block_idx] or memory[1]
          local ref_idx = math.random(1, math.max(block_idx, 1))
          if s > 0 and i > 0 then
            ref_idx = l * lane_size + (s - 1) * segment_size + math.random(1, i)
          elseif s > 0 then
            ref_idx = l * lane_size + (s - 1) * segment_size
          end
          memory[block_idx + 1] = G_block(prev, memory[ref_idx + 1] or memory[1])
        end
      end
    end
  end
end

-- Argon2i (data-independent)
function argon2.argon2i(t_cost, m_cost, p, pwd, salt, dkLen)
  return argon2._argon2(t_cost, m_cost, p, pwd, salt, dkLen, ARGON2_I)
end

function argon2.argon2i_hex(t_cost, m_cost, p, pwd, salt, dkLen)
  return bytes.to_hex(argon2.argon2i(t_cost, m_cost, p, pwd, salt, dkLen))
end

-- Argon2d (data-dependent)
function argon2.argon2d(t_cost, m_cost, p, pwd, salt, dkLen)
  return argon2._argon2(t_cost, m_cost, p, pwd, salt, dkLen, ARGON2_D)
end

function argon2.argon2d_hex(t_cost, m_cost, p, pwd, salt, dkLen)
  return bytes.to_hex(argon2.argon2d(t_cost, m_cost, p, pwd, salt, dkLen))
end

-- Argon2id (mixed)
function argon2.argon2id(t_cost, m_cost, p, pwd, salt, dkLen)
  return argon2._argon2(t_cost, m_cost, p, pwd, salt, dkLen, ARGON2_ID)
end

function argon2.argon2id_hex(t_cost, m_cost, p, pwd, salt, dkLen)
  return bytes.to_hex(argon2.argon2id(t_cost, m_cost, p, pwd, salt, dkLen))
end

-- Implementacao interna do Argon2
function argon2._argon2(t_cost, m_cost, p, pwd, salt, dkLen, type)
  assert(t_cost >= 1, "t_cost deve ser >= 1")
  assert(m_cost >= 8 * p, "m_cost deve ser >= 8 * p")
  assert(p >= 1, "parallelism deve ser >= 1")
  assert(#salt >= 8, "salt deve ter pelo menos 8 bytes")

  -- print("Argon2: t=" .. t_cost .. " m=" .. m_cost .. " p=" .. p)

  -- Passo 1: H0 = BLAKE2b(parametros)
  local H0 = initial_hash(type, ARGON2_VERSION, t_cost, m_cost, p, pwd, salt, dkLen)

  -- Passo 2: Aloca memoria
  local block_count = math.floor(m_cost * 1024 / BLOCK_SIZE)
  local memory = {}

  -- Passo 3: Preenche a memoria
  fill_memory(memory, H0, m_cost, p)

  -- Passo 4: Iteracoes
  for t = 1, t_cost - 1 do
    for i = 1, block_count do
      local prev = memory[i]
      local ref = math.random(1, block_count)
      memory[i] = G_block(prev, memory[ref])
    end
  end

  -- Passo 5: Finalizacao
  local final_block = memory[1]
  for i = 2, block_count do
    final_block = bytes.xor(final_block, memory[i])
  end

  -- Passo 6: Saida
  return blake2b.blake2b(final_block, dkLen)
end

return argon2
