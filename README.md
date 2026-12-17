# Домашнее задание «Уязвимости и атаки на информационные системы» — Левыкин Денис

## Лабораторное окружение

- Компьютер: MacBook Air с Apple Silicon.
- Исследуемая система: Metasploitable 2 в UTM с эмуляцией x86.
- Сеть: Host Only.
- Адрес Metasploitable: `192.168.128.2`.
- Сканирование: Nmap на macOS.
- Анализ пакетов: Wireshark, интерфейс `bridge102`.

## Задание 1. Поиск служб и уязвимостей

Выполнено сканирование 1000 наиболее распространённых TCP-портов и определение версий служб:

```bash
sudo nmap -sV -v --stats-every 30s 192.168.128.2
```

Обнаружено 23 открытых TCP-порта:

| Порт | Служба и версия |
|---:|---|
| 21 | FTP — vsftpd 2.3.4 |
| 22 | SSH — OpenSSH 4.7p1 |
| 23 | Telnet — Linux telnetd |
| 25 | SMTP — Postfix |
| 53 | DNS — ISC BIND 9.4.2 |
| 80 | HTTP — Apache 2.2.8 |
| 111 | RPCbind |
| 139 | NetBIOS, предположительно |
| 445 | SMB — Samba |
| 512 | exec — netkit-rsh rexecd |
| 513 | login, предположительно |
| 514 | shell — Netkit rshd |
| 1099 | Java RMI |
| 1524 | bindshell — Metasploitable root shell |
| 2049 | NFS |
| 2121 | FTP — ProFTPD 1.3.1 |
| 3306 | MySQL 5.0.51a |
| 5432 | PostgreSQL, предположительно |
| 5900 | VNC |
| 6000 | X11 |
| 6667 | UnrealIRCd |
| 8009 | AJP13, предположительно |
| 8180 | Служба не определена |

Версия Samba дополнительно проверена на ВМ командой `smbd --version`: **3.0.20-Debian**. В исполняемом файле IRC-сервера обнаружена строка **Unreal3.2.8.1**.

### Найденные записи об уязвимостях

| Служба | Описание | Ссылка |
|---|---|---|
| vsftpd 2.3.4 | Выполнение команд через закладку в некоторых сборках | [Exploit-DB 17491](https://www.exploit-db.com/exploits/17491) |
| Samba 3.0.20 | Выполнение команд через `username map script` | [Exploit-DB 16320](https://www.exploit-db.com/exploits/16320) |
| UnrealIRCd 3.2.8.1 | Выполнение команд через закладку в некоторых сборках | [Exploit-DB 16922](https://www.exploit-db.com/exploits/16922) |

Для Samba также проверена настройка: `username map script = /etc/samba/scripts/mapusers.sh`.

Версии и настройки сопоставлены с описаниями уязвимостей. Эксплуатация не проводилась, поэтому фактическая эксплуатируемость конкретных сборок не подтверждена.

## Задание 2. Анализ сканирований

Захваты сделаны в Wireshark на интерфейсе `bridge102`.

| Режим | Команда | Наблюдаемые пакеты и результат |
|---|---|---|
| SYN | `sudo nmap -n -Pn -sS -p 80 192.168.128.2` | Mac отправил SYN, открытый порт 80 ответил SYN/ACK, затем Mac отправил RST. Nmap: `open`. |
| FIN | `sudo nmap -n -Pn -sF -p 80,81 192.168.128.2` | Отправлен FIN. Порт 80 не ответил — `open\|filtered`; порт 81 ответил RST/ACK — `closed`. |
| Xmas | `sudo nmap -n -Pn -sX -p 80,81 192.168.128.2` | Отправлен пакет с флагами FIN, PSH и URG. Порт 80 не ответил — `open\|filtered`; порт 81 ответил RST/ACK — `closed`. |
| UDP | `sudo nmap -n -Pn -sU -p 53,54321 192.168.128.2` | Порт 53 ответил DNS-пакетом — `open`. Для порта 54321 сервер вернул ICMP Port Unreachable — `closed`. |

В записи Wireshark для FIN и Xmas видны исходные пакеты к порту 80, включая повторную отправку; ответного пакета от сервера на них нет. Nmap обозначает такой результат как open или filtered: отсутствие ответа само по себе не доказывает, что порт открыт, так как пакет или ответ мог быть отфильтрован. Открытость TCP-порта 80 дополнительно подтверждена SYN-сканированием.

### Файлы захвата Wireshark

- [SYN](captures/01-syn-scan.pcapng)
- [FIN](captures/02-fin-scan.pcapng)
- [Xmas](captures/03-xmas-scan.pcapng)
- [UDP](captures/04-udp-scan.pcapng)
