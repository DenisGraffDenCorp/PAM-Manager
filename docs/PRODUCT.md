# Product direction — PAM Manager v0.2

PAM Manager — административный инструмент, который связывает пользователя Linux
с точками входа, PAM-проверками, модулями и факторами. В v0.2 этот путь доступен
только для чтения:

```text
Пользователь
    ↓
Способ входа
    ↓
Настроенные проверки
    ↓
PAM-модули
    ↓
Привязанные факторы
```

Продукт не должен превращаться в системный report, hardware inventory,
USB-forensics или энциклопедию PAM. Технические данные показываются тогда, когда
они помогают понять или в будущем безопасно изменить аутентификацию.

## Текущий read-only scope

- обычные учётные записи и отдельный список system/service accounts;
- entry points `sddm`, `login`, `sudo`, `sshd`, если их PAM configuration files
  реально существуют;
- per-user summary из общего PAM stack и user-specific module config;
- password, USB, phone (только доказанная текущим config) и неизвестные PAM
  modules;
- technical PAM module/configuration screens;
- USB Mass Storage candidates с идентификаторами, нужными будущему enrollment.

Установка и явное обновление заменяют только user-owned binary PAM Manager.
Пункт `Обновление` и команда `pam-manager update` запускают Cargo install из
canonical GitHub source после явного действия пользователя. Background checks,
daemon, telemetry и изменения PAM в этот workflow не входят.

`pam_device.so` и `pam_phone.so` были проверены по доступным исходникам
`pam_device.c`/`pam_phone.c`, установленным binaries, module arguments и PAM
configuration files на development host. Оба исходника читают PAM user и строки
config формата `user VID PID serial`. `pam_device.so` возвращает `PAM_IGNORE` для
отсутствующего пользователя. `pam_phone.so` разрешает отсутствующего пользователя
только с `allow_unlisted`; без него отсутствие правила означает отказ. Оба
проверяют доступность устройства по VID/PID/USB Serial. `config=` меняет путь.
Прочие arguments не считаются user rules без поддержки в исходнике.

Security config может быть недоступен обычному пользователю. Это нормальное
неизвестное состояние: UI не объявляет factor привязанным, если правило нельзя
прочитать и доказать.

## Будущее управление

Целевой administrative workflow:

```text
Пользователь
    ↓
Способ входа
    ↓
Добавить/удалить проверку
    ↓
Выбрать фактор
    ↓
Preview PAM changes
    ↓
Apply
    ↓
Rollback if needed
```

Будущие факторы: пароль, USB, телефон, hardware token. Комбинации `password AND
USB` и `password OR USB` допустимы только когда PAM control semantics можно
корректно представить, проверить и восстановить. Extended control expressions
нельзя упрощать догадкой.

Будущая работа с паролем может включать change/reset, lock/unlock password
authentication и показ account/password state. Существующий plaintext password
получить или показать невозможно и не планируется.

Read-only функции должны продолжать работать без root, где позволяют permissions.
Write operations будут отдельно запрашивать privilege elevation. Privileged code
должен быть минимальным; PAM write требует preview, backup, apply and rollback.
Запускать весь PAM Manager постоянно как root не планируется.

## Будущий USB enrollment

Обычная USB enrollment схема рассматривается как сочетание:

- USB Serial;
- PARTUUID;
- filesystem UUID;
- случайный PAM Manager token file, например
  `/.pam-manager/device.key`.

PAM Manager генерирует token; host может хранить root-protected configuration
или token hash. Token не объявляется физически неудаляемым. Если пользователь
удаляет его, USB factor перестаёт проходить проверку и требуется administrator
re-enrollment.

USB Mass Storage при этом не становится hardware authenticator. Если readable
данные скопированы, а spoofable identifiers воспроизведены, устройство может
быть клонировано. Hardware-backed challenge-response — отдельный будущий factor,
а не свойство любой флешки.

Телефон также является отдельной будущей сущностью: MTP, ADB и другие interfaces
не моделируются как обычный USB storage. USB-C — connector/form factor, а не
отдельный authentication device type.

## Не реализовано в v0.2

PAM/security writes, password or account changes, group changes, USB token
creation, phone/MTP/ADB, FIDO2, YubiKey, smart cards, GUI, Bluetooth/network
authentication, daemon, monitoring, telemetry, Active Directory and privilege
helper намеренно остаются вне этого прохода.
