# scrypt

Key derivation function conforme RFC 7914.

## Status

- Funciona com parametros baixos
- N precisa ser potencia de 2
- r e p dentro de limites razoaveis

## Referencias

- RFC 7914: https://datatracker.ietf.org/doc/html/rfc7914
- Wikipedia: https://en.wikipedia.org/wiki/Scrypt

## Notas

O scrypt usa Salsa20/8 core como funcao de mixing. A implementacao segue o algoritmo do RFC passo a passo. E bem lento em Lua puro, mas funciona.
