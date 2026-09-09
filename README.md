# PAM Manager

`pam-manager` — Linux-only CLI-приложение для безопасного read-only анализа
локальной PAM-конфигурации. Текущая версия только читает системные файлы: она не
изменяет PAM, не устанавливает модули, не создаёт резервные копии и не запускает
`sudo`.

## Сборка и запуск

Требуется установленный Rust toolchain.

```bash
cargo build
cargo run -- status
```

Доступные команды:

```text
pam-manager users
pam-manager modules
pam-manager services
pam-manager status
```

- `users` читает `/etc/passwd` и `/etc/group`, затем показывает пользователей с
  UID не меньше 1000 и login shell, отличным от `nologin` и `false`.
- `modules` показывает файлы `pam_*.so` из `/usr/lib/security` и отдельно помечает
  `pam_phone.so` и `pam_manager_device.so`.
- `services` показывает активные строки типов `auth`, `account`, `password` и
  `session` из `/etc/pam.d/*`.
- `status` выводит числа объектов, наличие специальных модулей и факт их
  использования в активных PAM-строках.

## Безопасный тестовый root

Глобальный параметр `--root PATH` перенаправляет все пути чтения под указанный
каталог. Его можно указывать до или после команды:

```bash
cargo run -- --root tests/testroot users
cargo run -- status --root tests/testroot
```

В репозитории есть готовая фикстура `tests/testroot`, повторяющая нужные части
Linux-файловой системы. Поэтому тесты не зависят от содержимого реального `/etc`
и `/usr/lib/security`.

## Тесты

```bash
cargo test
```

Проект не использует `unsafe` и не содержит операций записи в анализируемое
дерево.

