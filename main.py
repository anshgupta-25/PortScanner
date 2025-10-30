#!/usr/bin/env python3
"""
main.py — single-file threaded TCP port scanner (CLI).

Features:
 - Interactive prompt when run without -t
 - Accepts plain host/IP, host:port, or full URL (http://host:port/...)
 - If a URL or host:port includes a port and user kept the default ports,
   the scanner will scan only that port.
 - Threaded TCP connect scanning and small banner grabs.
 - Save results to .csv or .json with -o

Usage:
    python3 main.py                # prompts for target
    python3 main.py -t example.com -p 1-65535
    python3 main.py -t http://127.0.0.1:9001/path
"""
from __future__ import annotations
import argparse
import socket
import concurrent.futures
import time
import sys
import json
import csv
from typing import Iterable, List, Tuple
from urllib.parse import urlparse

# -----------------------
# Scanner helpers
# -----------------------
def parse_ports(spec: str) -> List[int]:
    """Parse port specification like '1-1024', '22,80,443', or '1,3-10,20'."""
    ports = set()
    for part in spec.split(','):
        part = part.strip()
        if not part:
            continue
        if '-' in part:
            a, b = part.split('-', 1)
            a_i = int(a)
            b_i = int(b)
            if a_i > b_i:
                a_i, b_i = b_i, a_i
            if a_i < 1:
                a_i = 1
            if b_i > 65535:
                b_i = 65535
            ports.update(range(a_i, b_i + 1))
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)


def is_http_like(port: int) -> bool:
    return port in (80, 443, 8080, 8000, 8443)


def banner_grab(sock: socket.socket, target: str, port: int, http_get: bool) -> str:
    """
    Try to read a banner from a connected socket.
    If http_get is True and port looks HTTP-like, send a tiny GET to elicit a response.
    """
    try:
        sock.settimeout(0.6)
        if http_get and is_http_like(port):
            req = f"GET / HTTP/1.0\r\nHost: {target}\r\n\r\n".encode()
            try:
                sock.sendall(req)
            except Exception:
                pass
        data = b''
        try:
            data = sock.recv(1024)
        except Exception:
            pass
        if not data:
            return ''
        return data.decode(errors='ignore').strip().replace('\r', '').replace('\n', ' | ')
    except Exception:
        return ''


def scan_one(target_ip: str, port: int, timeout: float, http_get: bool) -> Tuple[int, bool, str]:
    """
    Attempt to connect to (target_ip, port). Return (port, is_open, banner).
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((target_ip, port))
        banner = banner_grab(sock, target_ip, port, http_get)
        return port, True, banner
    except (socket.timeout, ConnectionRefusedError):
        return port, False, ''
    except OSError:
        return port, False, ''
    finally:
        try:
            sock.close()
        except Exception:
            pass


def scan_ports(
    target: str,
    ports: Iterable[int],
    timeout: float = 0.8,
    workers: int = 200,
    http_get: bool = False,
) -> List[Tuple[int, str]]:
    """
    Scan ports on target (hostname or IP). Returns list of (open_port, banner) sorted.
    """
    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror as e:
        raise RuntimeError(f"Cannot resolve hostname {target}: {e}") from e

    results: List[Tuple[int, str]] = []
    ports_list = list(ports)

    if workers < 1:
        workers = 1
    if workers > 1000:
        workers = 1000

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as exe:
        future_to_port = {
            exe.submit(scan_one, target_ip, p, timeout, http_get): p for p in ports_list
        }
        try:
            for fut in concurrent.futures.as_completed(future_to_port):
                port, is_open, banner = fut.result()
                if is_open:
                    results.append((port, banner))
        except KeyboardInterrupt:
            print("\n[!] Interrupted by user. Shutting down threads...", file=sys.stderr)
            exe.shutdown(wait=False)
            raise

    results.sort(key=lambda x: x[0])
    return results


def write_output(results: List[Tuple[int, str]], filename: str) -> None:
    """Save results to CSV or JSON depending on filename extension."""
    lname = filename.lower()
    if lname.endswith('.csv'):
        try:
            with open(filename, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(['port', 'banner'])
                for p, b in results:
                    writer.writerow([p, b])
        except Exception as e:
            print(f"[!] Failed to write CSV: {e}", file=sys.stderr)
    elif lname.endswith('.json'):
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump([{'port': p, 'banner': b} for p, b in results], f, indent=2)
        except Exception as e:
            print(f"[!] Failed to write JSON: {e}", file=sys.stderr)
    else:
        print("[!] Unknown output extension. Use .csv or .json", file=sys.stderr)


# -----------------------
# CLI & normalization
# -----------------------
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Single-file threaded TCP port scanner (CLI)")
    p.add_argument('-t', '--target', required=False, help='Target hostname, host:port, or URL (if omitted you will be prompted)')
    p.add_argument('-p', '--ports', default='1-1024', help="Ports: '1-1024' or '22,80,443' or combo")
    p.add_argument('-w', '--workers', type=int, default=200, help='Number of threads (1-1000)')
    p.add_argument('--timeout', type=float, default=0.8, help='Socket timeout (seconds)')
    p.add_argument('--http-get', action='store_true', help='Send minimal HTTP GET to HTTP-like ports for better banners')
    p.add_argument('-o', '--output', help='Save results to file (.csv or .json)')
    return p.parse_args()


def get_target_interactive(provided: str | None) -> str:
    """Return target from CLI arg or prompt the user interactively."""
    if provided:
        return provided.strip()
    try:
        tgt = input("Enter target (IP, hostname, host:port, or URL): ").strip()
        if not tgt:
            print("[!] No target entered. Exiting.", file=sys.stderr)
            sys.exit(1)
        return tgt
    except KeyboardInterrupt:
        print("\n[!] Interrupted. Exiting.", file=sys.stderr)
        sys.exit(1)


def normalize_target_and_ports(raw_target: str, ports_spec: str, args) -> Tuple[str, List[int]]:
    """
    Normalize input so we get (host, ports_list).
    Accepts:
      - plain host or IP (e.g., example.com or 127.0.0.1)
      - host:port (e.g., 127.0.0.1:9001)
      - URL (e.g., http://example.com:9001/path)
    If URL/host included a port and user kept default ports, only that port will be scanned.
    """
    p = urlparse(raw_target)
    host = None
    url_port = None

    if p.scheme and p.hostname:
        host = p.hostname
        url_port = p.port
    else:
        # handle plain host:port (no scheme). IPv6 with colons is not fully parsed here;
        # for IPv6 you should use [::1]:port format.
        if ':' in raw_target and raw_target.count(':') == 1:
            # host:port
            h, possible_port = raw_target.split(':', 1)
            if possible_port.isdigit():
                host = h
                url_port = int(possible_port)
            else:
                host = raw_target  # treat as name containing colon (unlikely)
        else:
            host = raw_target

    # decide ports list
    if url_port and (ports_spec == '1-1024'):
        ports_list = [url_port]
    else:
        ports_list = parse_ports(ports_spec)

    return host, ports_list


def main() -> None:
    args = parse_args()
    raw_target = get_target_interactive(args.target)

    # normalize host and ports (accept URLs / host:port)
    host, ports = normalize_target_and_ports(raw_target, args.ports, args)

    # Resolve now (friendly message)
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        print(f"[!] Could not resolve target: {host}", file=sys.stderr)
        sys.exit(2)

    print(f"Scanning target: {host} ({ip})")
    print(f"Ports: {len(ports)} ports — workers: {args.workers} — timeout: {args.timeout}s")
    if args.http_get:
        print("HTTP GET: enabled for HTTP-like ports (80,443,8080,8000,8443)")

    start = time.time()
    try:
        results = scan_ports(host, ports, timeout=args.timeout, workers=args.workers, http_get=args.http_get)
    except KeyboardInterrupt:
        print("[!] Scan cancelled by user.", file=sys.stderr)
        sys.exit(1)
    except RuntimeError as e:
        print(f"[!] Error: {e}", file=sys.stderr)
        sys.exit(2)

    duration = time.time() - start
    print(f"\nScan finished in {duration:.2f}s — {len(results)} open ports found.\n")

    if results:
        for port, banner in results:
            if banner:
                print(f"[+] {port:5d}/tcp open\t{banner}")
            else:
                print(f"[+] {port:5d}/tcp open")

    if args.output:
        write_output(results, args.output)
        print(f"Results written to {args.output}")

    sys.exit(0)


if __name__ == '__main__':
    main()
