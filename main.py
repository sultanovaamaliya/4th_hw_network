#!/usr/bin/env python3
import sys
import time
import argparse
import ipaddress
import logging
import socket
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
from scapy.all import conf, sr1, IP, IPv6, ICMP, TCP, UDP
from scapy.all import ICMPv6EchoRequest, ICMPv6EchoReply, ICMPv6DestUnreach

WHOIS_CACHE = {} #простой кэш


def is_target_reached(reply, is_ipv6, proto, target_ip):
    src_ip = reply[IPv6].src if is_ipv6 and IPv6 in reply else (reply[IP].src if IP in reply else None)

    if src_ip == target_ip:
        return True

    if proto == "icmp":
        if not is_ipv6 and ICMP in reply and reply[ICMP].type == 0:
            return True
        if is_ipv6 and ICMPv6EchoReply in reply:
            return True

    elif proto == "udp":
        if not is_ipv6 and ICMP in reply:
            if reply[ICMP].type == 3 and reply[ICMP].code == 3:
                return True
        elif is_ipv6 and ICMPv6DestUnreach in reply:
            return True

    elif proto == "tcp":
        if TCP in reply:
            return True

    return False


def get_as_number(ip_str):
    if ip_str in WHOIS_CACHE:
        return WHOIS_CACHE[ip_str]

    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private or ip_obj.is_loopback:
            WHOIS_CACHE[ip_str] = "AS-Private"
            return "AS-Private"
    except ValueError:
        return "AS?"

    asn = "AS?"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.0)
        s.connect(("whois.cymru.com", 43))

        request = f" -v {ip_str}\r\n"
        s.sendall(request.encode("utf-8"))

        raw_data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            raw_data += chunk
        s.close()

        lines = raw_data.decode("utf-8", errors="ignore").splitlines()
        for line in lines:
            parts = [col.strip() for col in line.split("|")]
            if len(parts) >= 2 and parts[0].isdigit():
                asn = f"AS{parts[0]}"
                break

    except Exception:
        asn = "AS?"

    WHOIS_CACHE[ip_str] = asn
    return asn


def create_packet(target_ip, is_ipv6, proto, ttl, port):
    if is_ipv6:
        ip_layer = IPv6(dst=target_ip, hlim=ttl)
    else:
        ip_layer = IP(dst=target_ip, ttl=ttl)

    if proto == "icmp":
        payload = ICMPv6EchoRequest() if is_ipv6 else ICMP()

    elif proto == "udp":
        payload = UDP(sport=33434, dport=port)

    elif proto == "tcp":
        payload = TCP(sport=33434, dport=port, flags="S")

    return ip_layer / payload


def main():
    parser = argparse.ArgumentParser(
        usage="traceroute [OPTIONS] IP_ADDRESS {tcp|udp|icmp}"
    )
    parser.add_argument("-t", "--timeout", type=float, default=2.0, help="Таймаут ответа (сек)")
    parser.add_argument("-p", "--port", type=int, default=None, help="Порт для TCP/UDP")
    parser.add_argument("-n", "--max-hops", type=int, default=30, help="Максимальное число хопов")
    parser.add_argument("-v", action="store_true", help="Вывод автономной системы (AS)")
    parser.add_argument("ip_address", help="IP адрес (IPv4 или IPv6)")
    parser.add_argument("protocol", choices=["tcp", "udp", "icmp"], help="Протокол")

    args = parser.parse_args()

    try:
        ip_obj = ipaddress.ip_address(args.ip_address)
        is_ipv6 = isinstance(ip_obj, ipaddress.IPv6Address)
        target_ip = str(ip_obj)
    except ValueError:
        print(f"Ошибка: некорректный IP-адрес '{args.ip_address}'", file=sys.stderr)
        sys.exit(1)

    port = args.port
    if port is None:
        port = 80 if args.protocol == "tcp" else 33434

    for ttl in range(1, args.max_hops + 1):
        probe = create_packet(target_ip, is_ipv6, args.protocol, ttl, port)

        start_time = time.perf_counter()
        reply = sr1(probe, timeout=args.timeout, verbose=0)
        elapsed_ms = (time.perf_counter() - start_time) * 1000

        if reply is None:
            print(f"{ttl} *")
            continue

        responder_ip = reply[IPv6].src if is_ipv6 and IPv6 in reply else reply[IP].src

        time_str = f"[{elapsed_ms:.2f}ms]"

        if args.v:
            as_num = get_as_number(responder_ip)
            print(f"{ttl} {responder_ip} [{as_num}] {time_str}")
        else:
            print(f"{ttl} {responder_ip} {time_str}")

        if is_target_reached(reply, is_ipv6, args.protocol, target_ip):
            break


if __name__ == "__main__":
    main()