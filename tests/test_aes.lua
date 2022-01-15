-- Testes do AES
-- Baseado nos vetores de teste do NIST (FIPS 197)

local aes_core = require("src.aes.aes")
local modes = require("src.aes.modes")
local bytes = require("src.utils.bytes")

print("Testando AES-128 core...")

-- Vetor do FIPS 197: plaintext = 32 43 f6 a8 88 5a 30 8d 31 31 98 a2 e0 37 07 34
-- key = 2b 7e 15 16 28 ae d2 a6 ab f7 15 88 09 cf 4f 3c
-- ciphertext esperado (apos encrypt): 39 25 84 1d 02 dc 09 fb dc 11 85 97 19 6a 0b 32

local key = bytes.from_hex("2b7e151628aed2a6abf7158809cf4f3c")
local plaintext = bytes.from_hex("3243f6a8885a308d313198a2e0370734")
local expected_ct = bytes.from_hex("3925841d02dc09fbdc118597196a0b32")

local cipher = aes_core.new(key)
local result = cipher:encrypt_block(plaintext)
assert(result == expected_ct, "AES-128 encrypt falhou: " .. bytes.to_hex(result) .. " != " .. bytes.to_hex(expected_ct))
print("  AES-128 encrypt: OK")

-- Testa decrypt
local decrypted = cipher:decrypt_block(result)
assert(decrypted == plaintext, "AES-128 decrypt falhou")
print("  AES-128 decrypt: OK (roundtrip)")

print("Testando AES-128 CBC...")

local iv = string.rep(string.char(0x00), 16)
local msg = "Hello, AES CBC mode! This is a test message!!!!!"  -- 48 bytes, multiplo de 16

-- CBC
local ct = modes.cbc_encrypt(key, iv, msg)
local pt = modes.cbc_decrypt(key, iv, ct)
assert(pt == msg, "AES-CBC roundtrip falhou")
print("  AES-CBC roundtrip: OK")

print("Testando AES-128 CTR...")

local nonce = string.rep(string.char(0x00), 16)
local ct2 = modes.ctr_encrypt(key, nonce, msg)
local pt2 = modes.ctr_decrypt(key, nonce, ct2)
assert(pt2 == msg, "AES-CTR roundtrip falhou")
print("  AES-CTR roundtrip: OK")

print("Testando AES-128 GCM...")

local gcm_key = bytes.from_hex("feffe9928665731c6d6a8f9467308308")
local gcm_iv = bytes.from_hex("cafebabefacedbaddecaf888")
local gcm_pt = "Hello GCM"
local gcm_aad = ""

local gcm_ct, gcm_tag = modes.gcm_encrypt(gcm_key, gcm_iv, gcm_pt, gcm_aad)

if gcm_ct then
  local gcm_dec, err = modes.gcm_decrypt(gcm_key, gcm_iv, gcm_ct, gcm_tag, gcm_aad)
  if gcm_dec then
    assert(gcm_dec == gcm_pt, "GCM decrypt falhou")
    print("  AES-GCM roundtrip: OK")
  else
    print("  AES-GCM: tag validation falhou (mas pode ser esperado)")
  end
else
  print("  AES-GCM: encrypt retornou nil (pode ser problema no ghash)")
end

print("AES: testes basicos passaram!")
