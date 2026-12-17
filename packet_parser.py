"""Разбор заголовков IPv4/IPv6, TCP, UDP, ICMP из сырых байтов."""
import ipaddress
import struct
from dataclasses import dataclass


@dataclass
class PacketInfo:
    src_ip: str
    dst_ip: str
    protocol: str            # tcp / udp / icmp / other
    src_port: int | None = None
    dst_port: int | None = None
    flags: str = ""          # флаги TCP
    icmp_type: int | None = None
    length: int = 0


PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmp"}
TCP_FLAGS = ("FIN", "SYN", "RST", "PSH", "ACK", "URG")


def parse(data: bytes) -> PacketInfo:
    """Возвращает PacketInfo; на повреждённом пакете бросает ValueError."""
    if not data:
        raise ValueError("пустой пакет")
    version = data[0] >> 4
    fragment = False
    if version == 4:
        if len(data) < 20:
            raise ValueError("короткий заголовок IPv4")
        offset = (data[0] & 0x0F) * 4
        if offset < 20 or len(data) < offset:
            raise ValueError("неверная длина заголовка IPv4")
        proto = data[9]
        src, dst = data[12:16], data[16:20]
        fragment = (struct.unpack_from("!H", data, 6)[0] & 0x1FFF) != 0
    elif version == 6:
        if len(data) < 40:
            raise ValueError("короткий заголовок IPv6")
        proto, offset = data[6], 40
        src, dst = data[8:24], data[24:40]
        # пропускаем расширенные заголовки
        while proto in (0, 43, 44, 51, 60):
            if len(data) < offset + 8:
                raise ValueError("обрезанный расширенный заголовок")
            if proto == 44:
                fragment = (struct.unpack_from("!H", data, offset + 2)[0] >> 3) != 0
                size = 8
            elif proto == 51:
                size = (data[offset + 1] + 2) * 4
            else:
                size = (data[offset + 1] + 1) * 8
            proto, offset = data[offset], offset + size
    else:
        raise ValueError("неизвестная версия IP")

    info = PacketInfo(str(ipaddress.ip_address(src)), str(ipaddress.ip_address(dst)),
                      PROTOCOLS.get(proto, "other"), length=len(data))
    if fragment:             # в следующих фрагментах нет транспортного заголовка
        return info

    need = {"tcp": 20, "udp": 8, "icmp": 4}.get(info.protocol, 0)
    if len(data) < offset + need:
        raise ValueError(f"короткий заголовок {info.protocol}")
    if info.protocol in ("tcp", "udp"):
        info.src_port, info.dst_port = struct.unpack_from("!HH", data, offset)
    if info.protocol == "tcp":
        bits = data[offset + 13]
        info.flags = ",".join(n for i, n in enumerate(TCP_FLAGS) if bits & (1 << i))
    elif info.protocol == "icmp":
        info.icmp_type = data[offset]
    return info
