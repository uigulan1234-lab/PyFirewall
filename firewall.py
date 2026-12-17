"""Запуск (от администратора): python firewall.py --iface 12"""
import argparse
import logging
from logging.handlers import RotatingFileHandler

from packet_parser import parse
from rules import RuleSet


def make_logger(path):
    logger = logging.getLogger("firewall")
    logger.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(message)s")
    for handler in (RotatingFileHandler(path, maxBytes=5_000_000, backupCount=3,
                                        encoding="utf-8"), logging.StreamHandler()):
        handler.setFormatter(fmt)
        logger.addHandler(handler)
    return logger


def main():
    args = argparse.ArgumentParser(description="Учебный пакетный файрвол")
    args.add_argument("--iface", type=int, required=True, help="ifIndex интерфейса")
    args.add_argument("--rules", default="rules.json")
    args.add_argument("--log", default="firewall.log")
    options = args.parse_args()

    ruleset = RuleSet.load(options.rules)      # ошибка в правилах - не запускаемся
    log = make_logger(options.log)

    import pydivert                            # только Windows
    stats = {"allow": 0, "deny": 0}
    log.info("START iface=%s rules=%d default=%s",
             options.iface, len(ruleset.rules), ruleset.default)
    try:
        with pydivert.WinDivert(f"ifIdx == {options.iface} and (ip or ipv6)") as divert:
            while True:
                packet = divert.recv()
                direction = "in" if packet.is_inbound else "out"
                try:
                    info = parse(bytes(packet.raw))
                except ValueError as error:    # непонятный пакет не пропускаем
                    log.info("DENY %s ошибка разбора: %s", direction, error)
                    stats["deny"] += 1
                    continue
                action, rule = ruleset.decide(info, direction)
                stats[action] += 1
                if action == "allow":
                    divert.send(packet)        # не отправленный пакет отброшен
                if action == "deny" or ruleset.log_allowed:
                    log.info('%s %s %s %s:%s -> %s:%s flags=%s len=%d rule="%s"',
                             action.upper(), direction, info.protocol,
                             info.src_ip, info.src_port or "-",
                             info.dst_ip, info.dst_port or "-",
                             info.flags or "-", info.length, rule)
    except KeyboardInterrupt:
        pass
    finally:
        log.info("STOP allow=%d deny=%d", stats["allow"], stats["deny"])


if __name__ == "__main__":
    main()
