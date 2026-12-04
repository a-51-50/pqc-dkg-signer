# ACVP fixture provenance

`acvp_ml_dsa_65.json` is a filtered subset of the NIST ACVP-Server
`gen-val/json-files` ML-DSA FIPS 204 vectors:

- source: `https://github.com/usnistgov/ACVP-Server`
- paths: `gen-val/json-files/ML-DSA-keyGen-FIPS204`,
  `ML-DSA-sigGen-FIPS204`, `ML-DSA-sigVer-FIPS204`
- filter: `parameterSet = ML-DSA-65`, `signatureInterface = external`,
  `preHash = pure`
- kept: 5 keyGen, 5 deterministic sigGen, 5 randomized sigGen, and all 15
  external/pure sigVer cases (3 pass, 12 reject)
- fields are the ACVP prompt fields merged with `expectedResults.json` by
  `tcId`; hex strings are unchanged

The fixture is test data only. NIST does not endorse this project.

`acvp_slh_dsa_128s.json` is the corresponding filtered subset for
`SLH-DSA-SHA2-128s`: 5 key-generation cases and all 14 external/pure
verification cases (2 pass, 12 reject, including malformed signatures). SLH-DSA
signing vectors are intentionally omitted because 128s signing is very slow and
the profile is optional.

