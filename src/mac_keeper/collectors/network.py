"""macOS per-process and interface network incoming/outgoing data collectors."""

from __future__ import annotations

import csv
import io
import re
import subprocess
from dataclasses import dataclass, field

from mac_keeper.formatting import parse_human_bytes
from mac_keeper.models import InterfaceStats, NetworkConnection

_LSOF_STATE_RE = re.compile(r"\(([A-Z_]+)\)\s*$")


@dataclass
class PerProcessNetResult:
    """Result of querying per-process network bytes in/out."""

    by_pid: dict[int, tuple[int, int]]  # pid -> (bytes_in, bytes_out)
    available: bool
    notice: str = ""
    names_by_pid: dict[int, str] = field(default_factory=dict)


def parse_nettop_entries(output: str) -> dict[int, tuple[str, int, int]]:
    """Parse `nettop -P -L 1 -J bytes_in,bytes_out -x -n` CSV output.

    Returns mapping of PID -> (process_name, bytes_in, bytes_out).
    """
    results: dict[int, tuple[str, int, int]] = {}
    if not output.strip():
        return results

    reader = csv.reader(io.StringIO(output))
    in_idx: int | None = None
    out_idx: int | None = None
    proc_idx: int = 0

    for row in reader:
        if not row:
            continue
        lowered = [cell.strip().lower() for cell in row]
        if "bytes_in" in lowered and "bytes_out" in lowered:
            in_idx = lowered.index("bytes_in")
            out_idx = lowered.index("bytes_out")
            # Process column is either col 0 (standard `-P -L 1`) or col 1 if leading timestamp exists
            proc_idx = 1 if lowered[0] == "time" else 0
            continue

        if in_idx is None or out_idx is None:
            continue
        if len(row) <= max(proc_idx, in_idx, out_idx):
            continue

        proc_token = row[proc_idx].strip()
        if not proc_token or "." not in proc_token:
            continue

        # Process names may contain dots (e.g. com.apple.WebKit.Networking.1234)
        proc_name, pid_str = proc_token.rsplit(".", 1)
        if not pid_str.isdigit():
            continue

        pid = int(pid_str)
        bytes_in = parse_human_bytes(row[in_idx])
        bytes_out = parse_human_bytes(row[out_idx])
        prev_name, prev_in, prev_out = results.get(pid, (proc_name.strip(), 0, 0))
        results[pid] = (prev_name or proc_name.strip(), prev_in + bytes_in, prev_out + bytes_out)

    return results


def parse_nettop_csv(output: str) -> dict[int, tuple[int, int]]:
    """Parse `nettop -P -L 1 -J bytes_in,bytes_out -x -n` CSV output.

    Returns mapping of PID -> (bytes_in, bytes_out).
    """
    entries = parse_nettop_entries(output)
    return {pid: (b_in, b_out) for pid, (_name, b_in, b_out) in entries.items()}


def parse_nettop_process_sockets(output: str) -> list[NetworkConnection]:
    """Parse `nettop -p <pid> -L 1 -J bytes_in,bytes_out -x -n` for per-socket I/O."""
    connections: list[NetworkConnection] = []
    if not output.strip():
        return connections

    reader = csv.reader(io.StringIO(output))
    in_idx: int | None = None
    out_idx: int | None = None
    name_idx = 0

    for row in reader:
        if not row:
            continue
        lowered = [cell.strip().lower() for cell in row]
        if "bytes_in" in lowered and "bytes_out" in lowered:
            in_idx = lowered.index("bytes_in")
            out_idx = lowered.index("bytes_out")
            name_idx = 1 if lowered[0] == "time" else 0
            continue

        if in_idx is None or out_idx is None or len(row) <= max(name_idx, in_idx, out_idx):
            continue

        label = row[name_idx].strip()
        # Socket rows look like: "tcp4 192.168.1.5:51234<->142.250.190.78:443"
        # or "udp4 *:5353<->*:*"
        if "<->" not in label:
            continue

        parts = label.split(None, 1)
        if len(parts) != 2:
            continue
        proto, endpoints = parts[0].upper(), parts[1].strip()
        local_addr, remote_addr = endpoints.split("<->", 1)
        connections.append(
            NetworkConnection(
                protocol=proto,
                local_address=local_addr.strip(),
                remote_address=remote_addr.strip(),
                state="",
                bytes_in=parse_human_bytes(row[in_idx]),
                bytes_out=parse_human_bytes(row[out_idx]),
            )
        )

    return connections


def parse_netstat_ibn(output: str) -> list[InterfaceStats]:
    """Parse `netstat -ibn` output into per-interface byte & packet counters.

    Deduplicates interface rows by using `<Link#...>` link-layer rows so IPv4/IPv6
    address aliases are never double-counted.
    """
    interfaces: dict[str, InterfaceStats] = {}
    lines = output.splitlines()
    if not lines:
        return []

    header_tokens = lines[0].split()
    try:
        ipkts_idx = header_tokens.index("Ipkts")
        ibytes_idx = header_tokens.index("Ibytes")
        opkts_idx = header_tokens.index("Opkts")
        obytes_idx = header_tokens.index("Obytes")
    except ValueError:
        return []

    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 10:
            continue
        if not parts[2].startswith("<Link#"):
            continue
        name = parts[0].rstrip("*")
        # When Address column is missing (blank), numeric columns shift left by 1
        offset = 0
        if len(parts) == len(header_tokens) - 1:
            offset = -1
        try:
            ipkts = int(parts[ipkts_idx + offset])
            ibytes = int(parts[ibytes_idx + offset])
            opkts = int(parts[opkts_idx + offset])
            obytes = int(parts[obytes_idx + offset])
        except (IndexError, ValueError):
            continue

        existing = interfaces.get(name)
        if existing is None or (ibytes + obytes) > (existing.bytes_in + existing.bytes_out):
            interfaces[name] = InterfaceStats(
                name=name,
                bytes_in=ibytes,
                bytes_out=obytes,
                packets_in=ipkts,
                packets_out=opkts,
            )

    return sorted(interfaces.values(), key=lambda i: i.bytes_in + i.bytes_out, reverse=True)


def parse_lsof_connections(output: str) -> list[NetworkConnection]:
    """Parse `lsof -i -n -P -a -p <pid>` output into NetworkConnection records."""
    connections: list[NetworkConnection] = []
    lines = output.splitlines()
    for line in lines[1:]:
        parts = line.split(None, 8)
        if len(parts) < 9:
            continue
        proto = parts[7].upper()
        name_col = parts[8].strip()
        state = ""
        state_match = _LSOF_STATE_RE.search(name_col)
        if state_match:
            state = state_match.group(1)
            name_col = name_col[: state_match.start()].strip()

        if "->" in name_col:
            local_addr, remote_addr = name_col.split("->", 1)
        else:
            local_addr, remote_addr = name_col, "*"

        connections.append(
            NetworkConnection(
                protocol=proto,
                local_address=local_addr.strip(),
                remote_address=remote_addr.strip(),
                state=state,
            )
        )
    return connections


def parse_lsof_connection_counts(output: str) -> dict[int, int]:
    """Parse `lsof -i -n -P -F pn` field output into pid -> open socket count."""
    counts: dict[int, int] = {}
    current_pid: int | None = None
    for line in output.splitlines():
        if not line:
            continue
        tag = line[0]
        value = line[1:]
        if tag == "p" and value.isdigit():
            current_pid = int(value)
        elif tag == "n" and current_pid is not None:
            counts[current_pid] = counts.get(current_pid, 0) + 1
    return counts


class NetworkCollector:
    """Collects per-process and system-wide network incoming/outgoing metrics."""

    def collect_per_process_io(self, timeout: float = 4.0) -> PerProcessNetResult:
        """Query per-process cumulative bytes_in and bytes_out via `nettop`."""
        cmd = [
            "/usr/bin/nettop",
            "-P",
            "-L",
            "1",
            "-J",
            "bytes_in,bytes_out",
            "-x",
            "-n",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return PerProcessNetResult(
                by_pid={},
                available=False,
                notice="nettop timed out while sampling per-process traffic.",
            )
        except OSError as exc:
            return PerProcessNetResult(
                by_pid={},
                available=False,
                notice=f"nettop unavailable: {exc}",
            )

        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip().splitlines()
            reason = err[0] if err else f"exit code {proc.returncode}"
            return PerProcessNetResult(
                by_pid={},
                available=False,
                notice=f"Per-process network stats unavailable ({reason}). Showing interface totals.",
            )

        entries = parse_nettop_entries(proc.stdout)
        return PerProcessNetResult(
            by_pid={pid: (b_in, b_out) for pid, (_name, b_in, b_out) in entries.items()},
            available=True,
            names_by_pid={pid: name for pid, (name, _in, _out) in entries.items() if name},
        )

    def collect_interfaces(self, timeout: float = 3.0) -> list[InterfaceStats]:
        """Collect system-wide network interface bytes in/out via `netstat -ibn`."""
        try:
            proc = subprocess.run(
                ["/usr/sbin/netstat", "-ibn"],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                return parse_netstat_ibn(proc.stdout)
        except (OSError, subprocess.SubprocessError):
            pass
        return []

    def collect_connection_counts(self, timeout: float = 4.0) -> dict[int, int]:
        """Collect open network socket counts per PID via `lsof -i -n -P -F pn`."""
        try:
            proc = subprocess.run(
                ["/usr/sbin/lsof", "-i", "-n", "-P", "-F", "pn"],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if proc.stdout:
                return parse_lsof_connection_counts(proc.stdout)
        except (OSError, subprocess.SubprocessError):
            pass
        return {}

    def collect_process_connections(self, pid: int, timeout: float = 4.0) -> list[NetworkConnection]:
        """Collect detailed network connections (endpoints + per-socket I/O) for one PID."""
        lsof_conns: list[NetworkConnection] = []
        try:
            proc = subprocess.run(
                ["/usr/sbin/lsof", "-i", "-n", "-P", "-a", "-p", str(pid)],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if proc.stdout:
                lsof_conns = parse_lsof_connections(proc.stdout)
        except (OSError, subprocess.SubprocessError):
            pass

        nettop_conns: list[NetworkConnection] = []
        try:
            proc = subprocess.run(
                [
                    "/usr/bin/nettop",
                    "-p",
                    str(pid),
                    "-L",
                    "1",
                    "-J",
                    "bytes_in,bytes_out",
                    "-x",
                    "-n",
                ],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                nettop_conns = parse_nettop_process_sockets(proc.stdout)
        except (OSError, subprocess.SubprocessError):
            pass

        if not lsof_conns:
            return nettop_conns
        if not nettop_conns:
            return lsof_conns

        # Merge per-socket bytes_in/bytes_out from nettop into lsof connection entries
        io_lookup: dict[tuple[str, str], tuple[int, int]] = {}
        for nc in nettop_conns:
            key = (nc.local_address, nc.remote_address)
            prev_in, prev_out = io_lookup.get(key, (0, 0))
            io_lookup[key] = (prev_in + nc.bytes_in, prev_out + nc.bytes_out)

        matched_keys: set[tuple[str, str]] = set()
        for lc in lsof_conns:
            key = (lc.local_address, lc.remote_address)
            if key in io_lookup:
                lc.bytes_in, lc.bytes_out = io_lookup[key]
                matched_keys.add(key)

        for nc in nettop_conns:
            key = (nc.local_address, nc.remote_address)
            if key not in matched_keys and (nc.bytes_in > 0 or nc.bytes_out > 0):
                lsof_conns.append(nc)

        return lsof_conns
