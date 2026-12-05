# Experimental validation

## Scope

The project lead reports completing and reviewing all ten laboratory chapters in a dedicated Linux virtual machine in December 2026. This is author-reported functional validation, not an independent audit or certification. Individual execution logs have not been independently reviewed for this document.

| Chapter | Validation scope | Reported status |
| --- | --- | --- |
| A.1 | Environment and ML-KEM smoke test | Completed |
| A.2 | ML-KEM examples | Completed |
| A.3 | ML-DSA examples | Completed |
| A.4 | SLH-DSA examples | Completed |
| A.5 | PQ encryption | Completed |
| A.6 | Hybrid key establishment | Completed |
| A.7 | Hybrid signatures and firmware | Completed |
| A.8 | TLS experiments | Completed after local corrections |
| A.9 | Performance benchmarks | Completed |
| A.10 | Cryptographic agility | Completed |

## Reference environment and evidence

- `requirements.txt`: Python dependency versions.
- `results/environment.txt`: environment information.
- `results/a09/environment.json`: benchmark environment metadata.
- `results/a09/benchmark_results.csv` and `benchmark_samples.csv`: summary and raw timing data.
- `results/`: chapter-specific measurements and plots.
- `tls-lab/results/`: TLS handshake sizes, timing and plots.
- `results/a10/cryptographic_inventory.json`: demonstrator inventory.

Consult these files for exact versions and measurements; no unverified CPU, RAM or operating system details are asserted here. A.8 required a separate OpenSSL 3.5 installation because the original system OpenSSL 3.0.13 did not support the required PQ TLS functionality.

## Interpretation

Timing measurements are specific to the VM, native library builds and measurement methods. They do not establish MCU performance, side-channel resistance, real-time guarantees or production security. Review each chapter's benchmark scope before comparing results.

## Pre-publication checks still required

- [ ] Reproduce installation and representative exercises from a clean clone.
- [ ] Verify native library versions and installation instructions against the reference environment.
- [ ] Check that all required generated directories can be recreated.
- [ ] Review tracked content and Git history for secrets and unintended personal data.
- [ ] Confirm the final PDFs match the released scripts and corrections.
- [ ] Record release commit and validation date after the release is created.

Independent security review and target-hardware validation are outside the completed laboratory scope.
