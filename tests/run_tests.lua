-- Runner de testes simples (sem framework, so Lua puro mesmo)
-- Cada modulo tem seu proprio arquivo de teste

local tests = {
  "test_sha",
  "test_hmac",
  "test_aes",
  "test_scrypt",
  "test_argon2",
  "test_ans",
  "test_rsa",
}

local passed = 0
local failed = 0

for _, name in ipairs(tests) do
  print("=" .. string.rep("=", 60) .. "=")
  print(" Rodando testes: " .. name)
  print("=" .. string.rep("=", 60) .. "=")

  local ok, err = pcall(dofile, "tests/" .. name .. ".lua")

  if ok then
    print("[OK] " .. name .. " passou")
    passed = passed + 1
  else
    print("[FALHOU] " .. name .. ": " .. tostring(err))
    failed = failed + 1
  end

  print()
end

print(string.rep("=", 62))
print(" Resumo: " .. passed .. " passaram, " .. failed .. " falharam")
print(string.rep("=", 62))

if failed > 0 then
  os.exit(1)
end
