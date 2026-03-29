import hashlib
import json
import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

# --- TASK 1: HASHING (SHA-256) ---
def get_file_hash(filepath):
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(4096):
            sha256.update(chunk)
    return sha256.hexdigest()

# --- TASK 4: RSA KEY GENERATION ---
def generate_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    return private_key, public_key

def run_project():
    folder = "files_to_sign"
    filepath = os.path.join(folder, "test.txt")
    manifest_path = os.path.join(folder, "metadata.json")

    # --- SETUP ---
    # Create folder if not exists
    if not os.path.exists(folder):
        os.makedirs(folder)

    # Create file ONLY if it doesn't exist
    if not os.path.exists(filepath):
        with open(filepath, "w") as f:
            f.write("This is a secure message for my project!")

    # --- KEY GENERATION ---
    priv_key, pub_key = generate_keys()

    # --- SENDER SIDE (ONLY FIRST RUN) ---
    if not os.path.exists(manifest_path):
        # Create manifest
        manifest = {
            f: get_file_hash(os.path.join(folder, f))
            for f in os.listdir(folder)
            if f != "metadata.json"
        }

        # Save manifest
        with open(manifest_path, "w") as f:
            json.dump(manifest, f, indent=4)

        # Convert manifest to bytes
        manifest_bytes = json.dumps(manifest).encode()

        # Sign the manifest
        signature = priv_key.sign(
            manifest_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        print("\n--- SENDER SIDE ---")
        print("Files scanned, hashed, manifest created & signed.")

    else:
        print("\n--- SENDER SIDE ---")
        print("Manifest already exists. Skipping signing step.")

        # Load existing manifest
        with open(manifest_path, "r") as f:
            manifest = json.load(f)

        manifest_bytes = json.dumps(manifest).encode()

        # Re-sign (for demo simplicity — real systems would store signature)
        signature = priv_key.sign(
            manifest_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

    # --- RECEIVER SIDE ---
    print("\n--- RECEIVER SIDE ---")

    try:
        # Verify signature
        pub_key.verify(
            signature,
            manifest_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        print("Signature is AUTHENTIC! (Origin Confirmed)")

        # Check file integrity
        for filename, original_hash in manifest.items():
            file_path = os.path.join(folder, filename)

            if not os.path.exists(file_path):
                print(f"{filename}: MISSING!")
                continue

            current_hash = get_file_hash(file_path)

            if current_hash == original_hash:
                print(f"{filename}: OK (Integrity Verified)")
            else:
                print(f"{filename}: TAMPERED! (Data Poisoning Detected)")

    except Exception:
        print("ALERT: Signature is FAKE or INVALID!")

if __name__ == "__main__":
    run_project()
