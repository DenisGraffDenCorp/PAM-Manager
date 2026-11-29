# Установка PAM Manager на Kali, Debian и Arch

Пакет `pam-manager-0.3.0rc3-1-x86_64.pkg.tar.zst` содержит PAM Manager,
USB helper, клиент для изолированной проверки PAM, документацию и примеры.
Пакет устанавливает команды в `/usr/bin` и helper в `/usr/lib/pam-manager`.
Rust и Cargo нужны только при сборке из исходников.

## Kali Rolling и Debian 13 amd64

Скачайте .deb и SHA256SUMS из одного релиза GitHub, затем проверьте файл.

~~~bash
pkg=pam-manager_0.3.0~rc3-1_amd64.deb
awk -v file="$pkg" '$2 == file {print}' SHA256SUMS | sha256sum --strict -c - &&
  gh attestation verify "$pkg" --repo DenisGraffDenCorp/PAM-Manager \
    --source-ref refs/tags/v0.3.0-rc.3 &&
  sudo apt install "./$pkg"
~~~

Для установки уже проверенного файла используйте
`sudo apt install ./pam-manager_0.3.0~rc3-1_amd64.deb`.

Проверка на ноутбуке после установки:

~~~bash
dpkg-query -S /usr/bin/pam-manager
/usr/bin/pam-manager --version
/usr/bin/pam-manager status
/usr/bin/pam-manager services
/usr/bin/pam-manager --lang en
~~~

На физическом ноутбуке используйте информационные меню и
`pam-manager events --json` в пределах выданных прав. Эксперименты с PAM
и USB-токенами выполняйте в отдельной тестовой среде.

Чтобы обновиться, скачайте и проверьте новый .deb и выполните
`sudo apt install ./НОВЫЙ_ПАКЕТ.deb` поверх установленного. Для удаления
выполните `sudo apt remove pam-manager`. Автоматическая доставка обновлений
через `apt upgrade` потребовала бы отдельного APT-репозитория.

## Arch Linux x86_64

Откройте [GitHub Releases](https://github.com/DenisGraffDenCorp/PAM-Manager/releases)
и скачайте пакет и `SHA256SUMS` из одного релиза. Для проверки GitHub
attestation потребуется `gh` с авторизацией через `gh auth login`. В каталоге со скачанными файлами проверьте пакет:

```bash
pkg=pam-manager-0.3.0rc3-1-x86_64.pkg.tar.zst
test "$(sha256sum -- "$pkg" | cut -d ' ' -f 1)" = "$(awk -v file="$pkg" '$2 == file {print $1}' SHA256SUMS)" &&
  gh attestation verify "$pkg" --repo DenisGraffDenCorp/PAM-Manager \
    --signer-workflow DenisGraffDenCorp/PAM-Manager/.github/workflows/arch-release.yml \
    --source-ref refs/tags/v0.3.0-rc.3 &&
  sudo pacman -U -- "$pkg"
```

Команды сверяют SHA-256 и подтверждают происхождение пакета из release workflow.
Attestation GitHub и проверка подписей pacman выполняются отдельно. Если локальная
настройка pacman требует PGP-подпись, соблюдайте эту настройку. Репозиторий
публикует GitHub attestation и хеши; отдельная PGP-подпись пакета не выпускается.
Если вы проверили пакет заранее, для установки достаточно одной команды:

```bash
sudo pacman -U ./pam-manager-0.3.0rc3-1-x86_64.pkg.tar.zst
```

```bash
pacman -Qo /usr/bin/pam-manager
/usr/bin/pam-manager --version
/usr/bin/pam-manager
```

Меню открывается на русском, `--lang en` выбирает английский. Просмотр доступен
обычному пользователю. Для полного журнала нужны права чтения systemd journal.
SSH-уведомления требуют OpenSSH и настроенного получателя. Пакет кладёт примеры в
`/usr/share/doc/pam-manager/examples`, поэтому они не становятся активными
конфигурациями. Установка не трогает PAM, sudoers, SSH, accounts и USB policies.

## Обновление и переход с Cargo

`pam-manager update` выводит текущую версию, канал, источник установки и
доступный релиз GitHub. У предварительной сборки видны prereleases, у стабильной
сборки — стабильные релизы. Команда оставляет установленные файлы нетронутыми.

Для обновления скачайте и проверьте новый Arch-пакет по той же схеме и
выполните `sudo pacman -U ./НОВЫЙ_ПАКЕТ.pkg.tar.zst`. Pacman заменит старую
версию без предварительного удаления. GitHub Releases распространяет файлы
пакетов. Для обновления через `pacman -Syu` потребуется отдельный подписанный
репозиторий пакетов.

Перед переходом со сборки через Cargo проверьте обе записи:

```bash
type -a pam-manager
cargo install --list
```

Проверьте запуск `/usr/bin/pam-manager --version` после установки пакета. Если
`cargo install --list` показывает старый PAM Manager, удалите его тем же Cargo
и из того же install root, которым он установлен:

```bash
cargo uninstall pam-manager
hash -r
command -v pam-manager
pacman -Qo "$(command -v pam-manager)"
```

Ожидаемый путь — `/usr/bin/pam-manager`. При нестандартном `CARGO_HOME` или
`cargo install --root` укажите прежний install root. Если найден самостоятельный
бинарник в `/usr/local/bin`, выясните его происхождение, прежде чем перемещать
или удалять. Ещё активные PAM policy могут ссылаться на старый helper.

## Удаление

До удаления откатите применённые вами policy, которые ссылаются на helper пакета,
и проверьте текущие конфигурации PAM. Иначе существующая ссылка на удалённый
helper может приводить к отказу входа.

```bash
sudo pacman -R pam-manager
```

Созданные вручную конфигурации, USB-регистрации, правила, локальные журналы и
резервные копии транзакций остаются у владельцев. Удаляйте их отдельно после
проверки.

## Пределы prerelease

Продуктовые операции PAM предназначены для изолированного
`pam-manager-test`. Экспериментальный SSH gate относится к Debian VM и
пользователю `usbssh`. Пакет Arch не применяет такой gate. Для Arch поддержка
проверяется на x86_64, включая управление установленным пакетом через pacman.
Физический USB и production PAM требуют отдельной проверки.

Сборка использует Arch `makepkg` от непривилегированного пользователя.
Release workflow публикует бинарник, пакет и их SHA-256 после lifecycle тестов
на Arch. Воспроизводимые команды сборки лежат в `scripts/arch`.

[Стандартная схема Arch packaging и локальная установка через pacman](https://wiki.archlinux.org/title/Creating_packages).
[Проверка GitHub build attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).
