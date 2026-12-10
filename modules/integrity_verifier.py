import hashlib

class IntegrityVerifier:
    @staticmethod
    def calculate_hash(file_path):
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256.update(chunk)
        return sha256.hexdigest()

    @staticmethod
    def compare_hash(calculated_hash, reference_hashes=None):
        if not reference_hashes:
            return "Not Provided"
        clean_refs = {h.strip().lower() for h in reference_hashes if h.strip()}
        if not clean_refs:
            return "Not Provided"
        return "Match" if calculated_hash.lower() in clean_refs else "Mismatch"
