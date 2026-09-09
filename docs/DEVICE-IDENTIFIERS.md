# Идентификаторы устройств в PAM Manager v0.2

Этот документ описывает security semantics, а не предлагает готовую PAM
аутентификацию. `Устойчивый` не означает `секретный`, а совпадение readable
identifier не является криптографическим доказательством владения устройством.

| Identifier | Layer / source | Persistence | Secret | Clone/spoof considerations | Authentication suitability |
|---|---|---|---|---|---|
| VID | USB descriptor, USB-IF vendor namespace | обычно постоянный для vendor | нет | общий для продукции vendor | не использовать отдельно |
| PID | USB descriptor, vendor-assigned product ID | обычно постоянный для model/family | нет | общий для экземпляров модели | не использовать отдельно |
| bcdDevice | USB device revision descriptor | обычно постоянный для revision | нет | описательное значение | не подходит |
| manufacturer / product | USB string descriptors | неизвестна/обычно стабильна | нет | строки сообщаются устройством и не уникальны | не подходит |
| USB serial | USB serial string descriptor | обычно сохраняется | нет | доступен host; uniqueness/anti-spoofing не гарантируются | лучший device-level некриптографический signal, если есть |
| USB bus/device number | Linux USB enumeration | временный | нет | меняется при enumeration/reconnect | не подходит |
| USB topology path | Linux sysfs host topology | зависит от host/порта | нет | описывает место подключения | не подходит как identity |
| udev `ID_SERIAL` | udev-composed property | следует исходным полям | нет | derived из vendor/model/serial/instance; не независим | только дополнительный signal |
| SCSI/storage serial | storage/udev device-reported field | обычно сохраняется | нет | может повторять USB serial; independence не предполагается | дополнительный device-level signal |
| WWN | storage/udev device-reported field | обычно сохраняется | нет | readable value, не proof of private key | дополнительный device-level signal |
| disk identifier | partition-table metadata | до изменения partition table | нет | копируется/изменяется вместе с metadata | auxiliary only |
| PARTUUID | partition-table metadata | до изменения partition table | нет | копируем/изменяем | auxiliary only |
| filesystem UUID | filesystem metadata via blkid/udev | до изменения filesystem metadata | нет | копируем/изменяем | auxiliary only |
| LABEL / PARTLABEL | filesystem/partition metadata | до изменения metadata | нет | пользовательское описательное значение | не подходит |
| `/dev/sdX` | Linux block enumeration | временный | нет | может измениться после reconnect/order change | не подходит |
| `/dev/disk/by-id` | udev link, composed identifiers | зависит от исходных fields | нет | derived name; не новый factor | auxiliary only |
| `/dev/disk/by-path` | udev host connection path | host/port-dependent | нет | идентифицирует путь подключения | не подходит как device identity |
| Составной fingerprint | не реализован | — | — | hash readable fields был бы воспроизводим вместе с ними | не реализован во избежание ложного доверия |
| Hardware-backed key | authenticator security boundary | зависит от hardware/model | private key должен быть non-exportable в соответствующей модели | challenge-response проверяет private-key operation | криптографическое доказательство при корректном протоколе |
| PUF | documented hardware capability | device-specific по модели PUF | зависит от конструкции | требует специального проектирования и оценки | только при подтверждённой capability/protocol |

## Обычный USB Mass Storage и authenticator

Упрощённо обычный накопитель предоставляет host блочный интерфейс:

```text
host ↔ USB Mass Storage ↔ controller ↔ NAND
```

Его descriptors и metadata пригодны для распознавания, но host может их
прочитать. PAM Manager не предполагает существование скрытого NAND serial,
controller silicon ID, OTP/eFuse или firmware secret: generic Mass Storage API
этого не гарантирует, а vendor-specific undocumented commands в v0.2 запрещены.

Hardware authenticator использует другой security model:

```text
host → challenge
       ↓
authenticator выполняет операцию private key внутри security boundary
       ↓
signature → host
```

Private key может генерироваться и храниться/выводиться внутри защищённой
hardware boundary; корректнее говорить о non-exportable key operation, а не о
ключе, «выгравированном в процессор». Наличие HID, Smart Card или другого class
interface само по себе ещё не доказывает такую реализацию.

## Physical Unclonable Functions

PUF использует вариации производства для device-specific response, fingerprint
или key derivation. Обычный NAND или USB controller не становится PUF только
из-за физических различий. PAM Manager может указать PUF лишь при наличии
документации конкретного hardware; измерять PUF на обычной флешке v0.2 не
пытается.

Источники и scope утверждений перечислены в [SOURCES.md](SOURCES.md).
