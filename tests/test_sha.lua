-- Testes do SHA-256 e SHA-512
-- Baseado nos vetores de teste do FIPS 180-4

local sha256 = require("src.sha.sha256")
local sha512 = require("src.sha.sha512")

-- SHA-256

local tests_sha256 = {
  { input = "", expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
  { input = "abc", expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
  { input = "message digest", expected = "f7846f55cf23e14eebeab5b4e1550cad5b509e3348fbc4efa3a1413d393cb650" },
  { input = "secure hash algorithm", expected = "f30ceb2bb2829e79e4ca9753d35a8ecc00262d164cc077080295381cbd643f0d" },
  { input = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", expected = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" },
}

print("Testando SHA-256...")

for i, t in ipairs(tests_sha256) do
  local result = sha256.sha256(t.input)
  local status = result == t.expected and "OK" or "FALHOU"
  if status == "FALHOU" then
    print("  [" .. status .. "] teste " .. i .. ": esperado=" .. t.expected)
    print("    obtido=" .. result)
  end
  assert(result == t.expected, "SHA-256 teste " .. i .. " falhou")
end

print("  SHA-256: " .. #tests_sha256 .. " testes OK")

-- SHA-512 (so alguns testes, pq e mais devagar)

local tests_sha512 = {
  { input = "", expected = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e" },
  { input = "abc", expected = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f" },
}

print("Testando SHA-512...")

for i, t in ipairs(tests_sha512) do
  local result = sha512.sha512(t.input)
  assert(result == t.expected, "SHA-512 teste " .. i .. " falhou")
end

print("  SHA-512: " .. #tests_sha512 .. " testes OK")

print("SHA: todos os testes passaram!")
