#!/usr/bin/env bash
# Installs only PAM Manager itself. It never edits PAM configuration or installs packages.
set -u

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
LANGUAGE="${PAM_MANAGER_LANG:-ru}"
if [[ "${1:-}" == "--lang" && "${2:-}" =~ ^(ru|en)$ ]]; then
    LANGUAGE="$2"
elif [[ "${1:-}" =~ ^--lang=(ru|en)$ ]]; then
    LANGUAGE="${BASH_REMATCH[1]}"
fi

say() {
    if [[ "$LANGUAGE" == "en" ]]; then printf '%s\n' "$2"; else printf '%s\n' "$1"; fi
}

detect_system() {
    local distro_id="" distro_like=""
    if [[ -r /etc/os-release ]]; then
        # os-release is distribution-owned data; values are not executed.
        distro_id="$(sed -n 's/^ID=//p' /etc/os-release | head -n 1 | tr -d '\"')"
        distro_like="$(sed -n 's/^ID_LIKE=//p' /etc/os-release | head -n 1 | tr -d '\"')"
    fi
    case " $distro_id $distro_like " in
        *" arch "*) printf '%s' "Arch Linux" ;;
        *" kali "*) printf '%s' "Kali Linux" ;;
        *" debian "*) printf '%s' "Debian" ;;
        *) printf '%s' "Unknown" ;;
    esac
}

cargo_bin_dir() {
    if [[ -n "${CARGO_HOME:-}" ]]; then printf '%s/bin' "$CARGO_HOME"; else printf '%s/.cargo/bin' "$HOME"; fi
}

check_environment() {
    say "Проверка окружения" "Environment check"
    say "  Система: $(detect_system)" "  System: $(detect_system)"
    if command -v cargo >/dev/null 2>&1; then
        say "  Cargo: найден ($(cargo --version))" "  Cargo: found ($(cargo --version))"
    else
        say "  Cargo: не найден. Установите Rust и Cargo по официальной инструкции: https://www.rust-lang.org/tools/install" \
            "  Cargo: not found. Install Rust and Cargo using the official instructions: https://www.rust-lang.org/tools/install"
    fi
    local bin_dir
    bin_dir="$(cargo_bin_dir)"
    case ":$PATH:" in
        *":$bin_dir:"*) say "  PATH: $bin_dir доступен" "  PATH: $bin_dir is present" ;;
        *) say "  PATH: $bin_dir отсутствует" "  PATH: $bin_dir is missing" ;;
    esac
    printf '\n'
    say "Инструменты Device Inspector" "Device Inspector tools"
    check_tool udevadm "recommended"
    check_tool blkid "optional"
    check_tool lsblk "optional"
    check_tool lsusb "optional"
    check_tool bluetoothctl "optional"
}

check_tool() {
    local name="$1" importance="$2"
    if command -v "$name" >/dev/null 2>&1; then
        say "  $name: доступен" "  $name: available"
    else
        say "  $name: недоступен ($importance; installer ничего не устанавливает)" \
            "  $name: unavailable ($importance; the installer installs nothing automatically)"
    fi
}

offer_path_update() {
    local bin_dir line shell_name shell_file answer
    bin_dir="$(cargo_bin_dir)"
    case ":$PATH:" in *":$bin_dir:"*) return 0 ;; esac
    say "PAM Manager установлен, но $bin_dir отсутствует в PATH." \
        "PAM Manager is installed, but $bin_dir is not in PATH."
    if [[ "$LANGUAGE" == "en" ]]; then
        read -r -p "Add it automatically? [y/N] " answer
    else
        read -r -p "Добавить автоматически? [y/N] " answer
    fi
    [[ "${answer,,}" == "y" || "${answer,,}" == "yes" ]] || return 0
    shell_name="${SHELL:-}"
    shell_name="${shell_name##*/}"
    case "$shell_name" in
        bash) shell_file="$HOME/.bashrc" ;;
        zsh) shell_file="$HOME/.zshrc" ;;
        *)
            say "Shell $shell_name не поддерживается для автоматического изменения; добавьте $bin_dir вручную." \
                "Shell $shell_name is not supported for automatic changes; add $bin_dir manually."
            return 0
            ;;
    esac
    line='export PATH="$HOME/.cargo/bin:$PATH"'
    if [[ -n "${CARGO_HOME:-}" ]]; then line="export PATH=\"$bin_dir:\$PATH\""; fi
    if [[ ! -f "$shell_file" ]] || ! grep -Fqx "$line" "$shell_file"; then
        printf '\n%s\n' "$line" >> "$shell_file"
    fi
    say "PATH обновлён в $shell_file. Откройте новую shell session или выполните: source $shell_file" \
        "PATH updated in $shell_file. Open a new shell session or run: source $shell_file"
}

install_or_update() {
    if ! command -v cargo >/dev/null 2>&1; then
        say "Cargo не найден; установка не запущена." "Cargo was not found; installation was not started."
        return 1
    fi
    say "Установка/обновление из текущего каталога с исходным кодом..." \
        "Installing/updating from the current source checkout..."
    cargo install --path "$SCRIPT_DIR" --force || return 1
    local installed_binary
    installed_binary="$(cargo_bin_dir)/pam-manager"
    if command -v pam-manager >/dev/null 2>&1; then
        pam-manager --version
    elif [[ -x "$installed_binary" ]]; then
        "$installed_binary" --version
    else
        say "Cargo завершился, но binary pam-manager не найден." \
            "Cargo finished, but the pam-manager binary was not found."
        return 1
    fi
    offer_path_update
}

while true; do
    printf '\n'
    say "Установщик PAM Manager" "PAM Manager installer"
    say "Система: $(detect_system)" "System: $(detect_system)"
    printf '\n'
    say "  1  Установить / обновить PAM Manager" "  1  Install / update PAM Manager"
    say "  2  Проверить окружение" "  2  Check environment"
    say "  0  Выход" "  0  Exit"
    printf '\n'
    if [[ "$LANGUAGE" == "en" ]]; then read -r -p "Select: " choice; else read -r -p "Выберите пункт: " choice; fi
    case "${choice,,}" in
        1) install_or_update ;;
        2) check_environment ;;
        0|q|quit) exit 0 ;;
        *) say "Выберите доступный пункт." "Choose an available item." ;;
    esac
done
