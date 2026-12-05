import sys
import platform
import oqs
import cryptography

print("=" * 60)
print("POST-QUANTUM CRYPTOGRAPHY LABORATORY")
print("=" * 60)

# Display environment information
print("\nEnvironment information:")
print("Operating system:", platform.platform())
print("Architecture:", platform.machine())
print("Python:", sys.version.split()[0])
print("liboqs:", oqs.oqs_version())
print("liboqs-python:", oqs.oqs_python_version())
print("cryptography:", cryptography.__version__)

# Retrieve available cryptographic mechanisms
kem_algorithms = oqs.get_enabled_kem_mechanisms()
sig_algorithms = oqs.get_enabled_sig_mechanisms()

# Display available KEM algorithms
print("\nAvailable KEM algorithms:")

for algorithm in kem_algorithms:
    print(" -", algorithm)

# Display available signature algorithms
print("\nAvailable signature algorithms:")

for algorithm in sig_algorithms:
    print(" -", algorithm)

print("\n" + "=" * 60)
print("Environment check completed.")
print("=" * 60)
