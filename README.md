# Post-Quantum Cryptography in Industrial and Embedded Systems

An independent educational handbook and practical laboratory for understanding, evaluating and migrating to post-quantum cryptography (PQC), with particular emphasis on industrial and embedded systems.

**Project lead, technical editor and experimental validation:** Moises Lorenzo Leon

**Edition:** 1.0.0 (2026)

## The handbook

| Volume | Contents | PDF (planned location) |
| --- | --- | --- |
| I — Theoretical Foundations | Quantum threats, algorithms, hybrid approaches, migration, industrial constraints, CRA and cryptographic agility | `books/volume-1-theoretical-foundations.pdf` |
| II — Practical Implementations | Python laboratories, TLS experiments, performance evaluation and cryptographic agility | `books/volume-2-practical-implementations.pdf` |

The PDFs are intended to accompany this repository. The laboratory follows the chapter numbering in Volume II.

## Laboratory contents

| Chapter | Topic | Location |
| --- | --- | --- |
| A.1 | Environment setup | Root directory |
| A.2 | ML-KEM | `examples/a02_*.py`, `benchmarks/a02_*.py` |
| A.3 | ML-DSA | `examples/a03_*.py`, `benchmarks/a03_*.py` |
| A.4 | SLH-DSA | `examples/a04_*.py`, `benchmarks/a04_*.py` |
| A.5 | PQ encryption with ML-KEM and AES-GCM | `examples/a05_*.py`, `benchmarks/a05_*.py` |
| A.6 | Hybrid key establishment | `examples/a06_*.py`, `benchmarks/a06_*.py` |
| A.7 | Hybrid digital signatures and firmware | `examples/a07_*.py`, `benchmarks/a07_*.py` |
| A.8 | PQC in TLS 1.3 | `tls-lab/scripts/` |
| A.9 | Performance benchmarking | `benchmarks/a09/` |
| A.10 | Cryptographic agility | `examples/a10/` |

Reference measurements and plots are retained in `results/` and `tls-lab/results/`. Generated private keys, certificates, packet captures and test firmware are intentionally excluded.

## Getting started

Use a dedicated Debian-compatible Linux environment or virtual machine. Follow Chapter A.1 for the tested native liboqs installation procedure and Chapter A.8 for OpenSSL 3.5 setup. The commands below assume the repository root is the working directory.

```bash
sudo apt update
sudo apt install -y build-essential cmake ninja-build libssl-dev git python3 python3-pip python3-venv
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
export OQS_INSTALL_PATH="$PWD/native"
export PYOQS_VERSION="0.16.0"
mkdir -p results test_firmware tls-lab/certs tls-lab/captures tls-lab/results
python check_environment.py
python test_mlkem.py
```

The native liboqs dependency must be installed or built as described in Section 2 of the Volume 2 book; the Python requirements alone do not guarantee a working native installation. Use the versions recorded in the reference environment and the handbook if they differ from the illustrative commands above.

Run a first example from the repository root:

```bash
python examples/a02_mlkem_basic.py
```

For file-based exercises, follow the chapter's key-generation and firmware-generation steps before running dependent scripts. Do not reuse laboratory keys in production. For A.8, use the separate OpenSSL 3.5 installation described in the handbook; Python's `ssl` module may still use the system OpenSSL version. Run the TLS exercises from `tls-lab/` as instructed in A.8.

## Validation and limitations

The project lead reports completing the laboratory exercises in a dedicated Linux VM. See [VALIDATION.md](VALIDATION.md) for the scope, reference measurements and outstanding checks. Performance results are environment-specific and are not embedded-device measurements or worst-case execution-time guarantees.

The code is educational, not production-ready or independently security-audited. Custom cryptographic formats, policy demonstrations and hybrid constructions are not substitutes for reviewed protocols. The handbook does not constitute legal advice or establish CRA conformity.

## AI-assisted development

OpenAI ChatGPT was used extensively to assist in drafting the theoretical material, creating illustrations and developing initial source code. The project lead defined the scope, selected and organised the material, performed technical review and experimental validation, corrected identified issues and prepared the publication. Experimental results were obtained by running the laboratory exercises in a dedicated virtual environment.

This is an independent personal project, not an official publication or endorsement by an employer, standards organisation or OpenAI.

## Licensing

- Original repository code: [MIT License](LICENSE-CODE).
- Original handbook text and illustrations: [Creative Commons Attribution 4.0 International](LICENSE-BOOK), to the extent applicable rights are held by the licensor.
- Third-party materials and dependencies remain subject to their own terms.

## Citation and feedback

Use [CITATION.cff](CITATION.cff) when citing the handbook or its accompanying laboratory. Report reproducible issues with the chapter, script, environment and observed behaviour. Never include private keys, session secrets or other sensitive material in issue reports.

See [CHANGELOG.md](CHANGELOG.md) and [ERRATA.md](ERRATA.md) for changes and known corrections.
