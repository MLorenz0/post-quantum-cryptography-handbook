import oqs

print("liboqs version:", oqs.oqs_version())

algorithms = oqs.get_enabled_sig_mechanisms()

slh_algorithms = [
    algorithm
    for algorithm in algorithms
    if algorithm.upper().startswith(
        "SLH_DSA_PURE_"
    )
]

print("\nAvailable pure SLH-DSA algorithms:")

for algorithm in slh_algorithms:
    print(" -", algorithm)

print("\nTotal:", len(slh_algorithms))

if not slh_algorithms:
    raise RuntimeError(
        "No pure SLH-DSA algorithms found. "
        "Check the liboqs version and build options."
    )
