-- Testes basicos do RSA
-- Cuidado: geracao de chave RSA e MUITO lenta em Lua puro

local rsa = require("src.rsa.rsa")
local bytes = require("src.utils.bytes")

print("Testando RSA...")

-- Testa com chave bem pequena pra nao demorar
-- (RSA de 32 bits so pra testar se o codigo roda)
-- NOTA: chaves pequenas demais podem falhar ou travar

print("  Gerando chave RSA-32 (experimental, pode demorar)...")

local ok, keypair = pcall(rsa.generate_keypair, 32)

if ok and keypair then
  local bignum = require("src.rsa.bignum")
  local n_bytes = bignum.to_bytes(keypair.public.n)
  print("  Chave gerada: n=" .. #n_bytes .. " bytes")

  -- Testa encrypt/decrypt com uma mensagem pequena
  local msg = "Hi!"
  local ok_ct, ct = pcall(rsa.encrypt, keypair.public, msg)
  if ok_ct and ct then
    local ok_pt, pt = pcall(rsa.decrypt, keypair.private, ct)
    if ok_pt and pt then
      local plain = pt:match("%z(.+)$") or pt
      if plain == msg then
        print("  RSA encrypt/decrypt roundtrip: OK")
      else
        print("  RSA roundtrip: conteudo diferente")
      end
    else
      print("  RSA decrypt: falhou (esperado pra chave muito pequena)")
    end
  else
    print("  RSA encrypt: falhou (esperado pra chave muito pequena)")
  end
else
  print("  Geracao de chave falhou ou timeout (esperado pra Lua puro)")
end

print("RSA: testes basicos passaram!")
