"""Classify Modbus/SCADA events into severity + IOC tags.

Pure function — no I/O after module load.
"""
from __future__ import annotations

# Base tags applied to every SCADA event
_BASE_TAGS = ["scada", "modbus", "ics"]

# Modbus read function codes
_READ_FCS = {0x01, 0x02, 0x03, 0x04}

# Modbus write function codes
_WRITE_FCS = {0x05, 0x06, 0x0F, 0x10}

# Threshold for scan detection (number of registers in a single read)
SCAN_REGISTER_THRESHOLD = 20


def classify_connection() -> tuple[str, list[str]]:
    return "LOW", list(_BASE_TAGS) + ["connection"]


def classify_modbus_read(function_code: int, quantity: int) -> tuple[str, list[str]]:
    """Classify a Modbus read operation."""
    tags = list(_BASE_TAGS)
    if quantity > SCAN_REGISTER_THRESHOLD:
        tags.append("scan")
        return "MEDIUM", tags
    return "LOW", tags


def classify_modbus_write(function_code: int) -> tuple[str, list[str]]:
    """Classify a Modbus write operation — writes to a PLC are suspicious."""
    tags = list(_BASE_TAGS) + ["write-attack"]
    return "HIGH", tags


def classify_modbus_scan(quantity: int) -> tuple[str, list[str]]:
    """Classify a broad register scan (rapid sequential reads)."""
    tags = list(_BASE_TAGS) + ["scan"]
    return "MEDIUM", tags


def classify_unknown_fc(function_code: int) -> tuple[str, list[str]]:
    """Classify an unknown function code — likely reconnaissance."""
    tags = list(_BASE_TAGS) + ["recon"]
    return "MEDIUM", tags


def classify_rapid_connect() -> tuple[str, list[str]]:
    """Classify rapid connection attempts."""
    tags = list(_BASE_TAGS) + ["scan"]
    return "HIGH", tags


def classify_disconnect() -> tuple[str, list[str]]:
    return "LOW", list(_BASE_TAGS) + ["disconnect"]


def is_read_fc(function_code: int) -> bool:
    return function_code in _READ_FCS


def is_write_fc(function_code: int) -> bool:
    return function_code in _WRITE_FCS
