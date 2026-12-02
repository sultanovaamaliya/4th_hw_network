#!/usr/bin/env python3
import sys
import time
import argparse
import ipaddress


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