#!/usr/bin/env python3
"""
Verify EBICS letter hashes against keystore.
Replicates the hash algorithm from ebics-java-client AbstractInitLetter.java
"""

import subprocess
import hashlib
import sys
import re

def get_keys_from_p12(p12_path, password):
    """Extract all keys from PKCS12 file using keytool."""
    keys = {}
    
    # First get list of aliases
    result = subprocess.run([
        'keytool', '-list',
        '-keystore', p12_path,
        '-storepass', password,
        '-storetype', 'PKCS12'
    ], capture_output=True, text=True)
    
    # Parse aliases - format: "cht32110-a005, 09.12.2025, PrivateKeyEntry,"
    aliases = re.findall(r'^(\S+-(?:a005|e002|x002)),', result.stdout, re.MULTILINE | re.IGNORECASE)
    
    for alias in aliases:
        # Get verbose info for each alias
        result = subprocess.run([
            'keytool', '-list', '-v',
            '-alias', alias,
            '-keystore', p12_path,
            '-storepass', password,
            '-storetype', 'PKCS12'
        ], capture_output=True, text=True)
        
        # Extract key type
        key_type_match = re.search(r'(a005|e002|x002)', alias, re.IGNORECASE)
        if key_type_match:
            key_type = key_type_match.group(1).upper()
            keys[key_type] = parse_keytool_output(result.stdout)
    
    return keys

def parse_keytool_output(output):
    """Parse modulus and exponent from keytool -list -v output."""
    # The public key is embedded in the SubjectKeyIdentifier extension as ASN.1
    # Find the hex dump section after "SubjectKeyIdentifier"
    ski_match = re.search(r'SubjectKeyIdentifier\s*\[\s*KeyIdentifier\s*\[\s*((?:[0-9A-Fa-f]{4}:.*\n)+)', output)
    
    if ski_match:
        hex_dump = ski_match.group(1)
        # Extract just the hex bytes (first 48 chars of each line after the address)
        hex_bytes = ""
        for line in hex_dump.strip().split('\n'):
            # Format: "0000: 4D B1 B7 52 53 40 98 26   06 FB 57 D5 70 26 64 76  M..RS@.&..W.p&dv"
            match = re.match(r'[0-9A-Fa-f]{4}:\s+((?:[0-9A-Fa-f]{2}\s+)+)', line)
            if match:
                hex_bytes += match.group(1).replace(' ', '')
        
        # Parse the ASN.1 structure to find modulus and exponent
        # Structure: 30 82 01 22 (SEQUENCE) 30 0D (SEQUENCE - algorithm) ... 03 82 01 0F 00 (BIT STRING) 30 82 01 0A (SEQUENCE) 02 82 01 01 (INTEGER - modulus) ... 02 03 (INTEGER - exponent)
        
        # Find modulus: starts with 02 82 01 01 (INTEGER, length 257 bytes including leading 00)
        mod_match = re.search(r'02820101(00)?([0-9A-Fa-f]{512})', hex_bytes, re.IGNORECASE)
        if mod_match:
            modulus_hex = mod_match.group(2)  # Skip the leading 00 if present
        else:
            modulus_hex = None
        
        # Find exponent: 02 03 01 00 01 at the end (INTEGER, 3 bytes, value 65537)
        exp_match = re.search(r'0203([0-9A-Fa-f]{6})$', hex_bytes, re.IGNORECASE)
        if exp_match:
            exponent_hex = exp_match.group(1)
        else:
            exponent_hex = "010001"  # Default to 65537
        
        return {'modulus': modulus_hex, 'exponent': exponent_hex}
    
    return {'modulus': None, 'exponent': None}

def compute_ebics_hash(exponent_hex, modulus_hex):
    """
    Compute hash exactly like ebics-java-client does:
    1. exponent = Hex.encodeHexString(publicKey.getPublicExponent().toByteArray())
    2. modulus = Hex.encodeHexString(removeFirstByte(publicKey.getModulus().toByteArray()))
    3. hash = exponent + " " + modulus  (lowercase)
    4. if hash starts with '0', strip it
    5. SHA-256 the ASCII bytes
    """
    # Exponent: Java's toByteArray() returns minimal two's complement representation
    # For 65537 (0x10001), toByteArray() returns [0x01, 0x00, 0x01] -> hex "010001"
    exp_hex_java = exponent_hex.lower()
    
    # Modulus: already extracted without leading 00
    mod_hex = modulus_hex.lower()
    
    # Build the hash input string
    hash_input = exp_hex_java + " " + mod_hex
    
    # Strip leading '0' if present
    if hash_input.startswith('0'):
        hash_input = hash_input[1:]
    
    # SHA-256 hash of ASCII bytes
    digest = hashlib.sha256(hash_input.encode('ascii')).hexdigest().upper()
    
    # Format as "XX XX XX XX..." for display
    formatted = ' '.join(digest[i:i+2] for i in range(0, len(digest), 2))
    
    return formatted, hash_input

def main():
    if len(sys.argv) < 3:
        print("Usage: python verify_letter_hash.py <p12_file> <password>")
        print("Example: python verify_letter_hash.py /path/to/CHT32110.p12 mypassword")
        sys.exit(1)
    
    p12_path = sys.argv[1]
    password = sys.argv[2]
    
    print(f"Extracting keys from: {p12_path}\n")
    
    keys = get_keys_from_p12(p12_path, password)
    
    if not keys:
        print("No keys found! Check file path and password.")
        sys.exit(1)
    
    key_names = {
        'A005': 'Signature (A005)',
        'E002': 'Encryption (E002)',
        'X002': 'Authentication (X002)'
    }
    
    for alias in ['A005', 'X002', 'E002']:
        info = keys.get(alias)
        name = key_names.get(alias, alias)
        if info and info['modulus'] and info['exponent']:
            hash_value, hash_input = compute_ebics_hash(info['exponent'], info['modulus'])
            print(f"=== {name} ===")
            print(f"Hash: {hash_value[:47]}")
            print(f"      {hash_value[48:]}")
            print()
        else:
            print(f"=== {name} ===")
            print(f"Could not extract key info (got: {info})")
            print()

if __name__ == '__main__':
    main()
