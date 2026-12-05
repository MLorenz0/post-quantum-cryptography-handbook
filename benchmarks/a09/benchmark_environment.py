import hashlib
import json
import os
import platform
import ssl
import subprocess
import sys
import time

from datetime import datetime, timezone
from pathlib import Path

import cryptography
import oqs
import psutil

from benchmark_core import RESULTS


def command_output(command):

    try:

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=True,
            timeout=10
        )

        return result.stdout.strip()

    except (
        OSError,
        subprocess.SubprocessError
    ):

        return None


def source_hashes():

    directory = Path(__file__).parent

    return {
        file.name: hashlib.sha256(
            file.read_bytes()
        ).hexdigest()
        for file in sorted(
            directory.glob("*.py")
        )
    }


def save_environment(profile, categories):

    clock = time.get_clock_info(
        "perf_counter"
    )

    frequency = psutil.cpu_freq()

    environment = {
        "timestamp_utc": datetime.now(
            timezone.utc
        ).isoformat(),

        "benchmark_profile": profile,

        "selected_categories": categories,

        "operating_system": platform.platform(),

        "architecture": platform.machine(),

        "processor": platform.processor(),

        "logical_cpu_count": os.cpu_count(),

        "physical_cpu_count": psutil.cpu_count(
            logical=False
        ),

        "cpu_frequency_mhz": (
            frequency._asdict()
            if frequency else None
        ),

        "ram_bytes": psutil.virtual_memory().total,

        "python_version": sys.version,

        "python_ssl_openssl": ssl.OPENSSL_VERSION,

        "cryptography_version": (
            cryptography.__version__
        ),

        "liboqs_version": oqs.oqs_version(),

        "liboqs_python_version": (
            oqs.oqs_python_version()
        ),

        "enabled_kem_algorithms": list(
            oqs.get_enabled_kem_mechanisms()
        ),

        "enabled_signature_algorithms": list(
            oqs.get_enabled_sig_mechanisms()
        ),

        "clock_resolution_seconds": (
            clock.resolution
        ),

        "clock_implementation": (
            clock.implementation
        ),

        "cpu_information": command_output(
            ["lscpu"]
        ),

        "openssl_cli": command_output(
            ["openssl", "version", "-a"]
        ),

        "installed_python_packages": command_output(
            [sys.executable, "-m", "pip", "freeze"]
        ),

        "benchmark_source_sha256": source_hashes()
    }

    RESULTS.mkdir(
        parents=True,
        exist_ok=True
    )

    output = RESULTS / "environment.json"

    output.write_text(
        json.dumps(
            environment,
            indent=4
        ),
        encoding="utf-8"
    )

    print("Environment saved:", output)
