import time
import os
from Crypto.PublicKey import RSA, ECC
from Crypto.Hash import SHA256
from Crypto.Signature import pss, DSS

message = b'Ini adalah pesan uji untuk perbandingan performa kriptografi.'
message_hash = SHA256.new(message)

results = {
    "rsa": {},
    "ecc": {}
}

print("RSA-PSS and ECDSA Performance Comparison\n")

# RSA
print("RSA Test (Key size: 3072-bit, Signature scheme: PSS)")

# a. Generate Keys
rsa_key = RSA.generate(3072)
rsa_private_key = rsa_key
rsa_public_key = rsa_key.publickey()

# b. Key Sizes
results["rsa"]["private_key_size"] = len(rsa_private_key.export_key('DER'))
results["rsa"]["public_key_size"] = len(rsa_public_key.export_key('DER'))
print(f"RSA Private Key Size: {results['rsa']['private_key_size']} bytes")
print(f"RSA Public Key Size: {results['rsa']['public_key_size']} bytes")

# c. Signing
start_time = time.perf_counter()
signer_pss = pss.new(rsa_private_key)
rsa_signature = signer_pss.sign(message_hash)
end_time = time.perf_counter()
results["rsa"]["signing_time"] = (end_time - start_time) * 1000

results["rsa"]["signature_size"] = len(rsa_signature)
print(f"RSA Signature Size: {results['rsa']['signature_size']} bytes")
print(f"RSA Signing Time: {results['rsa']['signing_time']:.4f} ms")

# d. Verification
start_time = time.perf_counter()
verifier_pss = pss.new(rsa_public_key)
try:
    verifier_pss.verify(message_hash, rsa_signature)
    print("RSA-PSS Verification Success")
except (ValueError, TypeError):
    print("RSA-PSS Verification Failed")
end_time = time.perf_counter()
results["rsa"]["verification_time"] = (end_time - start_time) * 1000 
print(f"RSA-PSS Verification Time: {results['rsa']['verification_time']:.4f} ms")


print("\n" + "="*60 + "\n")

# ECC
print("ECDSA Test (Curve: NIST P-256, Signature scheme: ECDSA)")

# a. Generate Keys
ecc_key = ECC.generate(curve='P-256')
ecc_private_key = ecc_key
ecc_public_key = ecc_key.public_key()

# b. Key Sizes
results["ecc"]["private_key_size"] = len(ecc_private_key.export_key(format='DER'))
results["ecc"]["public_key_size"] = len(ecc_public_key.export_key(format='DER'))
print(f"ECC Private Key Size: {results['ecc']['private_key_size']} bytes")
print(f"ECC Public Key Size: {results['ecc']['public_key_size']} bytes")

# c. Signing
start_time = time.perf_counter()
signer_dss = DSS.new(ecc_private_key, 'fips-186-3')
ecc_signature = signer_dss.sign(message_hash)
end_time = time.perf_counter()
results["ecc"]["signing_time"] = (end_time - start_time) * 1000

results["ecc"]["signature_size"] = len(ecc_signature)
print(f"ECC Signature Size: {results['ecc']['signature_size']} bytes")
print(f"ECC Signing Time: {results['ecc']['signing_time']:.4f} ms")

# d. Verification
start_time = time.perf_counter()
verifier_dss = DSS.new(ecc_public_key, 'fips-186-3')
try:
    verifier_dss.verify(message_hash, ecc_signature)
    print("ECDSA Verification Success")
except (ValueError, TypeError):
    print("ECDSA Verification Failed")
end_time = time.perf_counter()
results["ecc"]["verification_time"] = (end_time - start_time) * 1000
print(f"ECDSA Verification Time: {results['ecc']['verification_time']:.4f} ms")


# comparisson summary
print(f"| Metrik                  | RSA-PSS (3072-bit)       | ECDSA (P-256)            | Pemenang Efisiensi |")
print(f"|-------------------------|--------------------------|--------------------------|--------------------|")
print(f"| Ukuran Kunci Privat     | {results['rsa']['private_key_size']:<24} | {results['ecc']['private_key_size']:<24} | ECC              |")
print(f"| Ukuran Kunci Publik     | {results['rsa']['public_key_size']:<24} | {results['ecc']['public_key_size']:<24} | ECC              |")
print(f"| Ukuran Tanda Tangan     | {results['rsa']['signature_size']:<24} | {results['ecc']['signature_size']:<24} | ECC              |")
print(f"| Waktu Penandatanganan (ms)| {results['rsa']['signing_time']:<24.4f} | {results['ecc']['signing_time']:<24.4f} | {'ECC' if results['ecc']['signing_time'] < results['rsa']['signing_time'] else 'RSA'}            |")
print(f"| Waktu Verifikasi (ms)   | {results['rsa']['verification_time']:<24.4f} | {results['ecc']['verification_time']:<24.4f} | {'ECC' if results['ecc']['verification_time'] < results['rsa']['verification_time'] else 'RSA'}            |")
print("="*60)