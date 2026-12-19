"""Normalize supported authentication log exports into AuthWatch's CSV schema."""

import argparse
import csv
import ipaddress
import json
import re
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

if __package__:
    from .init_db import AUTH_FIELDS
else:
    from init_db import AUTH_FIELDS


FIELDS = (*AUTH_FIELDS, "host")
UNKNOWN = "unknown"
WINDOWS_NAMESPACE = {"event": "http://schemas.microsoft.com/win/2004/08/events/event"}
SSH_LINE = re.compile(
    r"^(?P<time>\S+)\s+(?P<host>\S+)\s+sshd(?:-session)?(?:\[\d+\])?:\s+"
    r"(?P<status>Accepted|Failed)\s+(?P<method>\S+)\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+\d+(?:\s|$)"
)


def utc_timestamp(value):
    if not isinstance(value, str):
        raise ValueError("timestamp must be a string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.utcoffset() is None:
            # Native AuthWatch timestamps are already defined as UTC.
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", value):
                raise ValueError
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, OverflowError):
        raise ValueError(f"Invalid timestamp: {value!r}") from None


def clean_text(value, default=UNKNOWN):
    if value is None or value in ("", "-"):
        return default
    if not isinstance(value, str) or not value.strip() or not value.isprintable():
        raise ValueError("Expected a printable text field")
    return value.strip()


def normalized_ip(value):
    if value in (None, "", "-"):
        return None
    if not isinstance(value, str):
        raise ValueError("Source IP address must be a string")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(f"Invalid source IP address: {value!r}") from None
    return str(getattr(address, "ipv4_mapped", None) or address)


def auth_event(timestamp, username, source_ip, status, *, host=None, country=None, device=None):
    ip = normalized_ip(source_ip)
    user = clean_text(username, default=None)
    if not ip or not user:
        # Authentication with no network address or target user cannot be
        # reliably grouped into the supported network-based detectors.
        return None
    if status not in ("success", "failed"):
        raise ValueError(f"Invalid authentication status: {status!r}")
    return {
        "timestamp": utc_timestamp(timestamp),
        "username": user,
        "source_ip": ip,
        "country": clean_text(country),
        "event_type": "login",
        "status": status,
        "device": clean_text(device),
        "attack_type": "unlabeled",
        "host": clean_text(host, default=""),
    }


def native_jsonl(path):
    with path.open(encoding="utf-8-sig") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise ValueError("Expected an object")
                yield auth_event(
                    row["timestamp"], row["username"], row["source_ip"], row["status"],
                    host=row.get("host"), country=row.get("country"), device=row.get("device"),
                )
            except (KeyError, ValueError, TypeError) as error:
                raise ValueError(f"JSONL line {number}: {error}") from error


def windows_xml(path):
    raw = path.read_bytes()
    # Event exports do not require a document type or custom entities.
    if b"<!DOCTYPE" in raw.replace(b"\x00", b"").upper():
        raise ValueError("XML document types are unsupported")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as error:
        raise ValueError(f"Invalid Windows event XML: {error}") from error
    event_tag = f"{{{WINDOWS_NAMESPACE['event']}}}Event"
    elements = [root] if root.tag == event_tag else root.findall(".//event:Event", WINDOWS_NAMESPACE)
    if not elements:
        raise ValueError("Expected Windows Event XML with the Windows event namespace")
    for index, element in enumerate(elements, 1):
        system = element.find("event:System", WINDOWS_NAMESPACE)
        if system is None:
            raise ValueError(f"Event {index}: missing System element")
        event_id = system.findtext("event:EventID", namespaces=WINDOWS_NAMESPACE)
        if event_id not in ("4624", "4625"):
            yield None
            continue
        timestamp = system.find("event:TimeCreated", WINDOWS_NAMESPACE)
        fields = {
            field.attrib.get("Name"): field.text
            for field in element.findall("event:EventData/event:Data", WINDOWS_NAMESPACE)
        }
        user = fields.get("TargetUserName")
        domain = fields.get("TargetDomainName")
        if user and user != "-" and domain and domain != "-":
            user = f"{domain}\\{user}"
        try:
            yield auth_event(
                timestamp.attrib.get("SystemTime") if timestamp is not None else None,
                user, fields.get("IpAddress"), "success" if event_id == "4624" else "failed",
                host=system.findtext("event:Computer", namespaces=WINDOWS_NAMESPACE),
                device=fields.get("WorkstationName"),
            )
        except ValueError as error:
            raise ValueError(f"Windows event {index}: {error}") from error


def entra_json(path):
    with path.open(encoding="utf-8-sig") as stream:
        records = json.load(stream)
    if isinstance(records, dict):
        if records.get("@odata.nextLink"):
            raise ValueError("Export contains a continuation link. Combine all sign-in pages before importing.")
        records = records.get("value")
    if not isinstance(records, list):
        raise ValueError("Expected an array of Microsoft Graph signIn objects or a value array")
    for index, row in enumerate(records, 1):
        try:
            if not isinstance(row, dict):
                raise ValueError("Expected a signIn object")
            status = row["status"]["errorCode"]
            if type(status) is not int or status < 0:
                raise ValueError("status.errorCode must be a nonnegative integer")
            location = row.get("location") or {}
            device = row.get("deviceDetail") or {}
            device_value = device.get("deviceId")
            if not device_value and device.get("operatingSystem"):
                device_value = "os:" + clean_text(device["operatingSystem"])
            yield auth_event(
                row["createdDateTime"], row.get("userPrincipalName") or row.get("userId"),
                row.get("ipAddress"), "success" if status == 0 else "failed",
                country=location.get("countryOrRegion"),
                device=device_value,
            )
        except (KeyError, TypeError, AttributeError, ValueError) as error:
            raise ValueError(f"Entra sign-in {index}: {error}") from error


def sshd_text(path):
    with path.open(encoding="utf-8-sig") as stream:
        for number, line in enumerate(stream, 1):
            match = SSH_LINE.match(line.strip())
            if match is None:
                if re.search(r"sshd(?:-session)?(?:\[\d+\])?:\s+(?:Accepted|Failed)\s", line):
                    raise ValueError(f"SSH line {number}: expected timestamped authentication message")
                if line.strip():
                    yield None
                continue
            fields = match.groupdict()
            try:
                yield auth_event(
                    fields["time"], fields["user"], fields["ip"],
                    "success" if fields["status"] == "Accepted" else "failed", host=fields["host"],
                )
            except ValueError as error:
                raise ValueError(f"SSH line {number}: {error}") from error


READERS = {"native-jsonl": native_jsonl, "windows-xml": windows_xml, "entra-json": entra_json, "sshd": sshd_text}


def import_logs(source, output, log_format):
    source, output = Path(source), Path(output)
    if source.resolve() == output.resolve():
        raise ValueError("Input and output must be different files")
    if log_format not in READERS:
        raise ValueError(f"Unsupported log format: {log_format}")
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    imported = skipped = 0
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="", dir=output.parent, delete=False) as stream:
            temporary = Path(stream.name)
            writer = csv.DictWriter(stream, fieldnames=FIELDS)
            writer.writeheader()
            for event in READERS[log_format](source):
                if event is None:
                    skipped += 1
                    continue
                writer.writerow(event)
                imported += 1
        temporary.replace(output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return {"imported": imported, "skipped": skipped}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=READERS, required=True, dest="log_format")
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("data/imported_authentication.csv"))
    args = parser.parse_args(argv)
    try:
        result = import_logs(args.input, args.output, args.log_format)
    except (OSError, ValueError) as error:
        print(f"AuthWatch import: {error}", file=sys.stderr)
        return 1
    print(f"Imported {result['imported']:,} authentication records; skipped {result['skipped']:,}.")
    print(f"Normalized CSV: {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
