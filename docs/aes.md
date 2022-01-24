# AES (Advanced Encryption Standard)

Implementado conforme FIPS 197.

## Status

- AES-128: funciona
- AES-192: funciona (teoricamente)
- AES-256: funciona (teoricamente)
- CBC mode: funciona
- CTR mode: funciona
- GCM mode: funcionando, mas pode ter bugs no GHASH

## Referencias

- FIPS 197: https://csrc.nist.gov/publications/detail/fips/197/final
- NIST SP 800-38A (modos CBC, CTR)
- NIST SP 800-38D (GCM)

## Notas

O AES foi implementado seguindo a especificacao passo a passo. O MixColumns foi a parte mais chata de acertar. O GCM foi complicado por causa da multiplicacao no GF(2^128).
