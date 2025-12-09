# ebics-letter-verify

Verify EBICS INI/HIA letter hashes against PKCS12 keystore.

## Requirements

- Python 3.8+
- `keytool` (included with JDK)

## Usage

```bash
uv run verify_letter_hash.py <keystore.p12> <password>
```

## Example

```bash
uv run verify_letter_hash.py CHT32110.p12 "mypassword"
```

Output:

```
Extracting keys from: CHT32110.p12

=== Signature (A005) ===
Hash: 9F 58 0F DF 29 38 B6 FC EF 65 D9 F0 61 0B D6 F9
      8A 9F 62 AA EB B8 05 B7 3C FC CF 8A 45 74 DD 26

=== Authentication (X002) ===
Hash: 9B AF 34 FD 8A 10 99 6E F8 1F 44 C5 5D D9 33 A0
      76 ED 0E 15 0E E5 36 D4 DF 7C A2 AC 56 C9 3C 52

=== Encryption (E002) ===
Hash: 13 AC B8 F4 45 31 C5 DC E9 C8 43 08 0E D6 D8 DC
      B5 30 3C 0C A3 02 D8 0A 16 1D C0 0D 50 3F 5C DC
```

Compare these hashes with your INI/HIA letters to verify they match.

## Hash Algorithm

Computes SHA-256 of `"{exponent} {modulus}"` (lowercase hex, space-separated), matching the ebics-java-client library for EBICS H003/H004/H005 (key mode).
