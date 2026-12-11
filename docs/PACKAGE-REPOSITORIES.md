# Подключение подписанных репозиториев PAM Manager

Канал preview предназначен для предварительных версий. Менеджеры пакетов
используют метаданные обычного APT или Pacman репозитория. Ручная загрузка
пакетов нужна только при установке напрямую из GitHub Releases.

Используйте команды ниже после успешного развёртывания **Signed package
repositories**. GitHub Releases хранит предыдущие версии. GitHub Pages
хранит текущий снимок preview для amd64/x86_64.

## Kali Rolling и Debian 13 amd64

Выполните блок от обычного пользователя. Публичный ключ проверяется до его
установки. Настройка Signed-By ограничивает этот ключ указанным источником.
APT preferences разрешают брать с хоста Pages только pam-manager.

~~~bash
(
set -eu
BASE='https://denisgraffdencorp.github.io/PAM-Manager'
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
curl --proto '=https' -fsSL "$BASE/keys/apt.asc" -o "$work/apt.asc"
fingerprint=$(gpg --batch --with-colons --show-keys "$work/apt.asc" |
  awk -F: '$1=="pub"{n++; first=1} $1=="fpr" && first{print $10; first=0} END{if(n!=1)exit 1}')
test "$fingerprint" = 744A540688DF95F830BB3C55C278ED405AB37336
cat > "$work/pam-manager.sources" <<EOF
Types: deb
URIs: $BASE/apt
Suites: preview
Components: main
Architectures: amd64
Signed-By: /etc/apt/keyrings/pam-manager.asc
EOF
cat > "$work/pam-manager.pref" <<'EOF'
Package: pam-manager
Pin: origin denisgraffdencorp.github.io
Pin-Priority: 500

Package: *
Pin: origin denisgraffdencorp.github.io
Pin-Priority: -1
EOF
sudo install -d -m755 /etc/apt/keyrings
sudo install -m644 "$work/apt.asc" /etc/apt/keyrings/pam-manager.asc
sudo install -m644 "$work/pam-manager.sources" /etc/apt/sources.list.d/pam-manager.sources
sudo install -m644 "$work/pam-manager.pref" /etc/apt/preferences.d/pam-manager.pref
sudo apt update
sudo apt install pam-manager
)
~~~

После подключения откройте «Обновление» в PAM Manager. Для ручного
обновления одного пакета:

~~~bash
sudo apt update && sudo apt install --only-upgrade pam-manager
/usr/bin/pam-manager --version
~~~

Для удаления используйте sudo apt remove pam-manager. Чтобы отключить источник,
удалите три файла, созданных в блоке подключения.

Пакет содержит консоль и GUI. При обычной установке APT добавляет
рекомендуемые библиотеки GTK4 и polkit. Обновление из меню rc.5 использует
только индекс PAM Manager и рассчитывает на уже установленные библиотеки
рабочего стола. При их отсутствии после обновления индексов выполните
`sudo apt install --install-recommends pam-manager`.

На сервере используйте `sudo apt install --no-install-recommends pam-manager`.
Чтобы серверная установка не распаковывала файлы графического интерфейса,
добавьте следующие строки в `/etc/dpkg/dpkg.cfg.d/90-pam-manager-headless`
до установки пакета:

~~~text
path-exclude=/usr/bin/pam-manager-gui
path-exclude=/usr/lib/pam-manager/pam-manager-update
path-exclude=/usr/share/applications/io.github.denisgraffdencorp.PamManager.desktop
path-exclude=/usr/share/polkit-1/actions/org.pam-manager.update.policy
~~~

## Arch Linux x86_64

Ключ Arch отдельный. Pacman требует подписи базы и пакетов с доверенными
ключами. Локальная подпись добавляет доверие ключу в keyring Pacman. Pacman
использует общий keyring, поэтому системные репозитории должны оставаться
выше pam-manager в /etc/pacman.conf.

~~~bash
(
set -eu
BASE='https://denisgraffdencorp.github.io/PAM-Manager'
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
curl --proto '=https' -fsSL "$BASE/keys/arch.asc" -o "$work/arch.asc"
fingerprint=$(gpg --batch --with-colons --show-keys "$work/arch.asc" |
  awk -F: '$1=="pub"{n++; first=1} $1=="fpr" && first{print $10; first=0} END{if(n!=1)exit 1}')
test "$fingerprint" = 924EC419F7E058F94062F19AFCCC87E1B650D2E1
include='Include = /etc/pacman.d/pam-manager.conf'
if grep -Fqx '[pam-manager]' /etc/pacman.conf; then
  printf '%s\n' 'В pacman.conf уже есть отдельный блок pam-manager. Проверьте его перед миграцией.' >&2
  exit 1
fi
cat > "$work/pam-manager.conf" <<EOF
[pam-manager]
SigLevel = Required TrustedOnly
Server = $BASE/arch/\$arch
EOF
sudo pacman-key --add "$work/arch.asc"
sudo pacman-key --lsign-key "$fingerprint"
sudo install -m644 "$work/pam-manager.conf" /etc/pacman.d/pam-manager.conf
if ! grep -Fqx "$include" /etc/pacman.conf; then
  printf '\n%s\n' "$include" | sudo tee -a /etc/pacman.conf >/dev/null
fi
sudo pacman -Syu
sudo pacman -S pam-manager
)
~~~

После подключения обновляйте систему командой sudo pacman -Syu. Для удаления
приложения используйте sudo pacman -R pam-manager. Чтобы отключить источник,
удалите созданную строку Include, затем файл /etc/pacman.d/pam-manager.conf.
Если ключ больше нигде не нужен, удалите его через pacman-key --delete с полным
fingerprint.

Для GUI используются `gtk4` и `polkit`. Графический сеанс должен запускать
системный агент polkit. Перед установкой GUI предупреждает, что обычное
обновление Pacman охватывает всю систему.

## Подпись, публикация и проверка

Изолированный CI собирает предыдущую версию из сохранённого Git-коммита.
Контейнеры получают одноразовые публичные ключи. Они ставят старую версию и
обновляют её по тому же HTTP URL, который переключается на новый снимок,
затем запускают CLI. Отдельно проверяются недоступный источник, испорченная
подпись, повторное обновление, удаление и сохранность контрольных файлов.

Для production нужны GitHub Pages с источником GitHub Actions и среда
package-signing, ограниченная веткой master. В этой среде задаются
APT_SIGNING_KEY, APT_SIGNING_PASSPHRASE, ARCH_SIGNING_KEY и
ARCH_SIGNING_PASSPHRASE. Используйте только закрытые ключи, соответствующие
зафиксированным публичным ключам. GitHub запрашивает подтверждение владельца
перед каждой подписью. Подтверждайте только шаг sign из проверенного
.github/workflows/package-repositories.yml на master. Закрытые ключи
используются на runner до запуска тестовых контейнеров.

После включения запустите Signed package repositories с master для первого
развёртывания. После успешного release workflow на теге публикация запускается
через workflow_run. Она сверяет хеши и provenance уже собранных release
пакетов, проверяет подписи и устанавливает пакеты в контейнерах, затем
развёртывает Pages. Еженедельный запуск обновляет подписанный APT Release.
Подтверждайте еженедельный запуск вовремя: Valid-Until равен 30 дням. Не отключайте эту проверку при ошибке обновления.

Пакетные репозитории не создают PAM или SSH-конфигурации и не включают
аутентификацию по USB. При миграции с ручной установки проверьте
type -a pam-manager. Системный пакет запускается как /usr/bin/pam-manager.
