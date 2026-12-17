"""Загрузка правил из JSON и принятие решения."""
import ipaddress
import json

ACTIONS = {"allow", "deny"}
KEYS = {"name", "priority", "action", "direction", "protocol",
        "src_ip", "dst_ip", "src_port", "dst_port"}


def _ports(value):
    """80, "1000-2000" или [80, 443] -> список диапазонов."""
    result = []
    for item in value if isinstance(value, list) else [value]:
        low, _, high = str(item).partition("-")
        low, high = int(low), int(high or low)
        if not 0 <= low <= high <= 65535:
            raise ValueError(f"неверный порт: {item}")
        result.append(range(low, high + 1))
    return result


class Rule:
    def __init__(self, data: dict):
        unknown = set(data) - KEYS
        if unknown:          # опечатка не должна превращать правило в "для всех"
            raise ValueError(f"неизвестные поля правила: {unknown}")
        self.name = data.get("name", "без имени")
        self.priority = int(data.get("priority", 1000))
        self.action = data["action"]
        self.direction = data.get("direction")
        self.protocol = data.get("protocol")
        if self.action not in ACTIONS:
            raise ValueError(f"{self.name}: action должен быть allow или deny")
        if self.direction not in (None, "in", "out"):
            raise ValueError(f"{self.name}: direction должен быть in или out")
        if self.protocol not in (None, "tcp", "udp", "icmp"):
            raise ValueError(f"{self.name}: protocol должен быть tcp, udp или icmp")
        self.src_ip, self.dst_ip = (
            ipaddress.ip_network(data[k], strict=False) if k in data else None
            for k in ("src_ip", "dst_ip"))
        self.src_port, self.dst_port = (
            _ports(data[k]) if k in data else None for k in ("src_port", "dst_port"))

    def matches(self, packet, direction: str) -> bool:
        if self.direction and self.direction != direction:
            return False
        if self.protocol and self.protocol != packet.protocol:
            return False
        for net, ip in ((self.src_ip, packet.src_ip), (self.dst_ip, packet.dst_ip)):
            if net and ipaddress.ip_address(ip) not in net:
                return False
        for ranges, port in ((self.src_port, packet.src_port), (self.dst_port, packet.dst_port)):
            if ranges and (port is None or not any(port in r for r in ranges)):
                return False
        return True


class RuleSet:
    def __init__(self, config: dict):
        self.default = config.get("default_action", "allow")
        if self.default not in ACTIONS:
            raise ValueError("default_action должен быть allow или deny")
        self.log_allowed = bool(config.get("log_allowed", False))
        self.rules = sorted((Rule(r) for r in config.get("rules", [])),
                            key=lambda r: r.priority)

    @classmethod
    def load(cls, path: str):
        with open(path, encoding="utf-8") as file:
            return cls(json.load(file))

    def decide(self, packet, direction: str):
        """Первое подходящее правило по приоритету: (действие, имя)."""
        for rule in self.rules:
            if rule.matches(packet, direction):
                return rule.action, rule.name
        return self.default, "default"
