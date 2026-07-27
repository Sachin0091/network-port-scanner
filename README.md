# Network Port Scanner

A fast, multi-threaded TCP port scanner for auditing hosts on your own
network — see which ports are open and what service is likely running on
them.

> ⚠️ **Only scan hosts you own or have explicit written permission to test.**
> Port scanning systems without authorization is illegal in many jurisdictions
> (e.g. under the U.S. Computer Fraud and Abuse Act) and against most ISPs'
> terms of service.

## Features
- Multi-threaded scanning (configurable worker count) for fast results
- Accepts a port range (`1-1024`) or explicit list (`22,80,443`)
- Identifies common services (SSH, HTTP, HTTPS, MySQL, RDP, etc.)
- Configurable per-port timeout

## Usage
```bash
python port_scanner.py 127.0.0.1                       # scan localhost, ports 1-1024
python port_scanner.py 192.168.1.10 -p 1-65535 -w 500   # full scan, more threads
python port_scanner.py scanme.example.com -p 22,80,443  # scan specific ports
```

## Example
```
$ python port_scanner.py 127.0.0.1 -p 20-100
Scanning 127.0.0.1 (127.0.0.1) — 81 port(s)

PORT    SERVICE
22      SSH
80      HTTP

Scan complete: 2 open / 81 scanned
```

## Requirements
Python 3.10+, standard library only.
