# Errata

This file records corrections to the handbook and accompanying laboratory. Page numbers and affected editions should be added once the final PDFs are frozen.

## Pre-release corrections to verify in the final edition

| ID | Chapter | Issue | Correction |
| --- | --- | --- | --- |
| E-001 | A.8 | System OpenSSL 3.0.13 lacks the required PQ TLS functionality. | Install a separate OpenSSL 3.5 build and select it through PATH; do not replace the system library. |
| E-002 | A.8 | Importing the negotiation test module may execute its scenario loop. | Move scenario execution into `main()` and use `if __name__ == "__main__": main()`. |
| E-003 | A.8 | Repeated scenarios can fail with `OSError: [Errno 98] Address already in use` during the port check. | Set `SO_REUSEADDR` before binding the temporary checking socket. |

These items were identified during laboratory preparation and validation. Confirm that the final publication incorporates the corrections; they are not asserted to remain open defects.

## Reporting new errata

Include the volume, edition, chapter, section or page, a description of the issue, and a suggested correction if available. For code issues, include the script, environment and reproducible steps. Do not submit secrets or sensitive data.
