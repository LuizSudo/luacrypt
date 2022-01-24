# Argon2

Key derivation function vencedora do Password Hashing Competition (PHC). Implementada conforme RFC 9106.

## Status

- Argon2i: implementacao basica
- Argon2d: implementacao basica
- Argon2id: implementacao basica
- BLAKE2b: implementacao simplificada

## Referencias

- RFC 9106: https://datatracker.ietf.org/doc/html/rfc9106
- RFC 7693 (BLAKE2): https://datatracker.ietf.org/doc/html/rfc7693

## Notas

Implementacao educacional. O BLAKE2b foi o mais dificil por causa das operacoes de 64 bits em Lua 5.1. Pode ter bugs nas rotacoes de 64 bits. Nao usar em producao.
