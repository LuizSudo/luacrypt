# RSA (Rivest-Shamir-Adleman)

Implementacao basica de RSA com aritmetica de big numbers em Lua puro.

## Status

- Geracao de chave: funciona (mas muito lenta pra chaves > 64 bits)
- Encrypt/decrypt: funciona
- Assinatura: implementacao basica
- PKCS#1 v1.5 padding: implementado

## Referencias

- RFC 8017: https://datatracker.ietf.org/doc/html/rfc8017
- Wikipedia: https://en.wikipedia.org/wiki/RSA_(cryptosystem)

## Notas

RSA e o mais experimental do projeto. A geracao de primos e muito lenta porque faz Miller-Rabin em Lua puro. So funciona pra chaves pequenas (32-64 bits) em tempo viavel. Chaves > 128 bits demoram demais.
