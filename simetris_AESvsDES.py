import time
import os
import argparse
import statistics
from typing import Callable, Dict, List, Any

from Crypto.Cipher import AES, DES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes


class SymmetricCipher:
    """
    enkripsi & dekripsi simetris dengan AES-GCM, AES-CBC, dan DES-CBC.
    """
    def __init__(self, algorithm: str, key: bytes = None):
        self.algorithm = algorithm.upper()
        self.key = key

        if self.algorithm == "AES-GCM":
            self.cipher_class = AES
            self.mode = AES.MODE_GCM
            self.key_size = 32  # 256-bit
        elif self.algorithm == "AES-CBC":
            self.cipher_class = AES
            self.mode = AES.MODE_CBC
            self.key_size = 32  # 256-bit
            self.block_size = AES.block_size
        elif self.algorithm == "DES-CBC":
            self.cipher_class = DES
            self.mode = DES.MODE_CBC
            self.key_size = 8  # 64-bit
            self.block_size = DES.block_size
        else:
            raise ValueError("error")

        if self.key is None:
            self.key = get_random_bytes(self.key_size)
        elif len(self.key) != self.key_size:
            raise ValueError(f"error")

    def encrypt(self, plaintext: bytes) -> bytes:
        """
        Mengenkripsi data dan mengemasnya dalam format terstruktur.
        Format GCM: [16 byte nonce][16 byte tag][ciphertext]
        Format CBC: [IV size byte iv][ciphertext]
        """
        if self.mode == AES.MODE_GCM:
            cipher = self.cipher_class.new(self.key, self.mode)
            ciphertext, tag = cipher.encrypt_and_digest(plaintext)
            return cipher.nonce + tag + ciphertext
        else: # CBC Mode
            cipher = self.cipher_class.new(self.key, self.mode)
            padded_ciphertext = cipher.encrypt(pad(plaintext, self.block_size))
            return cipher.iv + padded_ciphertext

    def decrypt(self, encrypted_package: bytes) -> bytes:
        """Membongkar paket terenkripsi, memverifikasi, dan mendekripsi."""
        if self.mode == AES.MODE_GCM:
            nonce = encrypted_package[:16]
            tag = encrypted_package[16:32]
            ciphertext = encrypted_package[32:]
            
            cipher = self.cipher_class.new(self.key, self.mode, nonce=nonce)
            return cipher.decrypt_and_verify(ciphertext, tag)
        else: # CBC Mode
            iv = encrypted_package[:self.block_size]
            padded_ciphertext = encrypted_package[self.block_size:]

            cipher = self.cipher_class.new(self.key, self.mode, iv=iv)
            return unpad(cipher.decrypt(padded_ciphertext), self.block_size)


class CryptoBenchmark:
    def __init__(self, size_mb: int, runs: int):
        self.size_mb = size_mb
        self.runs = runs
        self.test_data = self._generate_data()
        self.algorithms: List[Dict[str, Any]] = []
        self.results: Dict[str, List[float]] = {}
        print(f"Ukuran data: {self.size_mb} MB, Jumlah pengujian: {self.runs}x.")

    def _generate_data(self) -> bytes:
        return get_random_bytes(self.size_mb * 1024 * 1024)

    def register_algorithm(self, name: str, algorithm_id: str):
        self.algorithms.append({"name": name, "id": algorithm_id})

    def run(self):
        print("\n" + "="*50)

        for algo in self.algorithms:
            name, algo_id = algo["name"], algo["id"]
            timings = []
            print(f"\nMenguji '{name}")

            # instance cipher sekali di luar loop untuk efisiensi
            cipher_instance = SymmetricCipher(algorithm=algo_id)

            for i in range(self.runs):
                start_time = time.perf_counter()
                cipher_instance.encrypt(self.test_data)
                end_time = time.perf_counter()
                timings.append(end_time - start_time)
                print(f"  -> Run {i+1}/{self.runs}: {timings[-1]:.6f} seconds")

            self.results[name] = timings
        

    def display_results(self):
        print("\n" + "="*70)
        print("---                   Hasil Akhir Benchmark                   ---")
        print("="*70)
        print(f"{'Algoritma':<35} | {'Rata-rata':>10} | {'Tercepat':>10} | {'Terlambat':>10}")
        print("-"*70)

        for name, timings in self.results.items():
            avg_time = statistics.mean(timings)
            min_time = min(timings)
            max_time = max(timings)
            print(f"{name:<35} | {avg_time:>10.6f} | {min_time:>10.6f} | {max_time:>10.6f}")
        
        print("="*70)



def main():
    parser = argparse.ArgumentParser(description="Framework Benchmark Kriptografi")
    parser.add_argument("--size", type=int, default=50, help="Ukuran data uji dalam Megabyte (MB).")
    parser.add_argument("--runs", type=int, default=5, help="Jumlah pengujian per algoritma.")
    args = parser.parse_args()

    benchmark = CryptoBenchmark(size_mb=args.size, runs=args.runs)
    
    benchmark.register_algorithm(name="AES-256 GCM (Standar modern (global))", algorithm_id="AES-GCM")
    benchmark.register_algorithm(name="AES-256 CBC (Enkripsi biasa)", algorithm_id="AES-CBC")
    benchmark.register_algorithm(name="DES CBC (Standar global)", algorithm_id="DES-CBC")
    
    benchmark.run()
    benchmark.display_results()

if __name__ == "__main__":
    main()