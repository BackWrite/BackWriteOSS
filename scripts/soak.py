#!/usr/bin/env python3
"""24-hour soak & RSS/FD leak-detection harness for bw-gateway.

Usage:
    python3 scripts/soak.py <bw-gateway-pid> [--duration-sec 86400] [--sample-sec 60] [--target-host 127.0.0.1] [--target-port 6432]

Fails with exit code 1 if:
  - Process RSS grows > 10% above steady-state baseline (measured after warm-up)
  - Open file descriptors (/proc/<pid>/fd) climb monotonically across 5 consecutive intervals
"""

import argparse
import os
import socket
import statistics
import subprocess
import sys
import time


def read_rss_kb(pid: int) -> int:
    out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
    return int(out)


def read_open_fds(pid: int) -> int:
    fd_dir = f"/proc/{pid}/fd"
    if os.path.isdir(fd_dir):
        return len(os.listdir(fd_dir))
    return 0


def probe_wire_latency_ms(host: str, port: int) -> float:
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=2.0) as sock:
            # Send a benign PG SSLRequest probe (8 bytes: len=8, code=80877103)
            sock.sendall(b"\x00\x00\x00\x08\x04\xd2\x16\x2f")
            sock.settimeout(1.0)
            _ = sock.recv(1)
    except OSError:
        pass
    return (time.perf_counter() - t0) * 1000.0


def main() -> int:
    parser = argparse.ArgumentParser(description="Backwrite bw-gateway 24h soak & leak harness")
    parser.add_argument("pid", type=int, help="PID of running bw-gateway / backwrite daemon process")
    parser.add_argument("--duration-sec", type=int, default=86400, help="Total soak duration (default 24h)")
    parser.add_argument("--sample-sec", type=int, default=60, help="Sampling interval in seconds (default 60s)")
    parser.add_argument("--target-host", default="127.0.0.1", help="Gateway host to probe")
    parser.add_argument("--target-port", type=int, default=0, help="Optional gateway TCP port to probe")
    args = parser.parse_args()

    start = time.time()
    baseline_rss_kb = None
    fd_history: list[int] = []
    latencies: list[float] = []

    print(f"[soak] monitoring pid={args.pid} duration={args.duration_sec}s sample={args.sample_sec}s")
    while (time.time() - start) < args.duration_sec:
        try:
            rss_kb = read_rss_kb(args.pid)
        except Exception as exc:
            print(f"[soak] FAIL: process {args.pid} exited or unreadable: {exc}", file=sys.stderr)
            return 1
        fds = read_open_fds(args.pid)
        fd_history.append(fds)

        if args.target_port > 0:
            for _ in range(5):
                latencies.append(probe_wire_latency_ms(args.target_host, args.target_port))

        if baseline_rss_kb is None and len(fd_history) >= 2:
            baseline_rss_kb = max(rss_kb, 1)

        p50 = statistics.median(latencies[-50:]) if latencies else 0.0
        p99 = sorted(latencies[-100:])[int(0.99 * len(latencies[-100:]))] if len(latencies) >= 10 else p50
        print(
            f"[soak] t={int(time.time() - start)}s rss={rss_kb / 1024:.2f}MB "
            f"fds={fds} p50={p50:.2f}ms p99={p99:.2f}ms"
        )

        if baseline_rss_kb is not None and rss_kb > baseline_rss_kb * 1.10:
            print(
                f"[soak] FAIL: RSS grew >10% over steady state "
                f"({rss_kb / 1024:.2f}MB vs baseline {baseline_rss_kb / 1024:.2f}MB)",
                file=sys.stderr,
            )
            return 1

        if len(fd_history) >= 6:
            recent = fd_history[-6:]
            if all(recent[i] < recent[i + 1] for i in range(len(recent) - 1)):
                print(f"[soak] FAIL: open FDs climbed monotonically: {recent}", file=sys.stderr)
                return 1

        time.sleep(args.sample_sec)

    print("[soak] PASS: RSS and FD budgets remained stable across full soak window.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
