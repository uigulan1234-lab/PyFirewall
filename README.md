# PyFirewall — учебный пакетный файрвол

Нужны Windows 10/11 x64, Python 3.10+ и права администратора.

## Запуск
    pip install -r requirements.txt
    Get-NetAdapter | Select Name, ifIndex
    python firewall.py --iface <ifIndex>
Остановка: Ctrl+C. После остановки трафик идёт как обычно.

## Как устроен
WinDivert перехватывает пакеты интерфейса -> packet_parser.py разбирает
заголовки -> rules.py выбирает первое подходящее правило по приоритету ->
allow: пакет отправляется дальше, deny: отбрасывается -> запись в firewall.log.

## Правила (rules.json)
Поля: name, priority (меньше = важнее), action (allow/deny), direction (in/out),
protocol (tcp/udp/icmp), src_ip и dst_ip (адрес или подсеть CIDR),
src_port и dst_port (число, "1000-2000" или список).
Пропущенное поле означает "любое". default_action действует, если правило не найдено.
Правила читаются при запуске.

## Демонстрация
| Команда | Ожидается |
|---|---|
| ping 8.8.8.8 | нет ответа |
| ping 1.1.1.1 | ответ есть |
| curl.exe http://example.com | не подключается |
| curl.exe https://example.com | работает |

Адрес neverssl в первом правиле может измениться: узнайте текущий через nslookup.

## Тесты
    python -m unittest -v

## Ограничения
Фильтрация без отслеживания соединений (stateless): при default_action=deny
нужно отдельно разрешать ответные пакеты. Фрагменты после первого не содержат
портов, поэтому правила по портам к ним не применяются.
