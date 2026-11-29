#!/usr/bin/env bash
# Installs PAM Manager itself. It never edits PAM, accounts, modules, or devices.
set -uo pipefail

LANGUAGE="${PAM_MANAGER_LANG:-ru}"
ASSUME_YES=0
SELF_TEST=0
DEFAULT_REPOSITORY="https://github.com/DenisGraffDenCorp/PAM-Manager"
while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --yes) ASSUME_YES=1 ;;
        --self-test) SELF_TEST=1 ;;
        --lang=ru|--lang=en) LANGUAGE="${1#--lang=}" ;;
        --lang)
            shift
            if [[ "${1:-}" != "ru" && "${1:-}" != "en" ]]; then
                printf '%s\n' "--lang requires ru or en" >&2
                exit 2
            fi
            LANGUAGE="$1"
            ;;
        --help)
            printf '%s\n' "Usage: install.sh [--yes] [--lang=ru|en]"
            exit 0
            ;;
        *)
            printf 'Unknown option: %s\n' "$1" >&2
            exit 2
            ;;
    esac
    shift
done

SCRIPT_SOURCE="${BASH_SOURCE[0]:-}"
if [[ -n "$SCRIPT_SOURCE" ]]; then
    SCRIPT_DIR="$(cd -- "$(dirname -- "$SCRIPT_SOURCE")" 2>/dev/null && pwd || printf '%s' '')"
else
    SCRIPT_DIR=""
fi

say() {
    if [[ "$LANGUAGE" == "en" ]]; then printf '%s\n' "$2"; else printf '%s\n' "$1"; fi
}

os_release_file() {
    printf '%s' "${PAM_MANAGER_OS_RELEASE:-/etc/os-release}"
}

detect_system() {
    local file distro_id="" distro_like=""
    file="$(os_release_file)"
    if [[ -r "$file" ]]; then
        distro_id="$(sed -n 's/^ID=//p' "$file" | head -n 1 | tr -d '\"')"
        distro_like="$(sed -n 's/^ID_LIKE=//p' "$file" | head -n 1 | tr -d '\"')"
    fi
    case " $distro_id $distro_like " in
        *" arch "*) printf '%s' "arch" ;;
        *" kali "*) printf '%s' "kali" ;;
        *" debian "*) printf '%s' "debian" ;;
        *) printf '%s' "unknown" ;;
    esac
}

system_label() {
    case "$1" in
        arch) printf '%s' "Arch Linux" ;;
        kali) printf '%s' "Kali Linux" ;;
        debian) printf '%s' "Debian" ;;
        *) printf '%s' "Unknown" ;;
    esac
}

cargo_bin_dir() {
    if [[ -n "${CARGO_INSTALL_ROOT:-}" ]]; then
        printf '%s/bin' "$CARGO_INSTALL_ROOT"
    elif [[ -n "${CARGO_HOME:-}" ]]; then
        printf '%s/bin' "$CARGO_HOME"
    else
        printf '%s/.cargo/bin' "$HOME"
    fi
}

local_source_available() {
    [[ -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/Cargo.toml" ]] &&
        grep -Fq 'name = "pam-manager"' "$SCRIPT_DIR/Cargo.toml"
}

canonical_repository() {
    if [[ -n "${PAM_MANAGER_REPOSITORY:-}" ]]; then
        printf '%s' "$PAM_MANAGER_REPOSITORY"
    elif local_source_available; then
        sed -n 's/^repository = "\([^"]*\)"/\1/p' "$SCRIPT_DIR/Cargo.toml" | head -n 1
    else
        printf '%s' "$DEFAULT_REPOSITORY"
    fi
}

dependency_packages() {
    local distro="$1" command="$2"
    case "$distro:$command" in
        arch:cargo|arch:rustc) printf '%s' "rust" ;;
        arch:git) printf '%s' "git" ;;
        kali:cargo|debian:cargo) printf '%s' "cargo" ;;
        kali:rustc|debian:rustc) printf '%s' "rustc" ;;
        kali:git|debian:git) printf '%s' "git" ;;
        *) printf '%s' "$command" ;;
    esac
}

required_commands() {
    printf '%s\n' cargo rustc
    if ! local_source_available; then printf '%s\n' git; fi
}

missing_commands() {
    local command
    while IFS= read -r command; do
        command -v "$command" >/dev/null 2>&1 || printf '%s\n' "$command"
    done < <(required_commands)
}

run_privileged() {
    if [[ "$EUID" -eq 0 ]]; then "$@"; else sudo "$@"; fi
}

install_dependencies() {
    local distro answer="" command package
    local -a missing packages
    distro="$(detect_system)"
    mapfile -t missing < <(missing_commands)
    if [[ "${#missing[@]}" -eq 0 ]]; then return 0; fi

    say "Не хватает компонентов:" "Missing components:"
    printf '  %s\n' "${missing[@]}"
    packages=()
    for command in "${missing[@]}"; do
        package="$(dependency_packages "$distro" "$command")"
        if [[ ! " ${packages[*]} " =~ " $package " ]]; then packages+=("$package"); fi
    done
    say "Для установки потребуются пакеты: ${packages[*]}" \
        "The following packages are required: ${packages[*]}"
    if [[ "$distro" == "unknown" ]]; then
        say "Установите их package manager вашей системы и повторите запуск." \
            "Install them with your system package manager and run this installer again."
        return 1
    fi
    if [[ "$ASSUME_YES" -ne 1 ]]; then
        if [[ ! -t 0 ]]; then
            say "Повторите с --yes для разрешения установки dependencies." \
                "Run again with --yes to allow dependency installation."
            return 1
        fi
        if [[ "$LANGUAGE" == "en" ]]; then
            read -r -p "Install required dependencies? [y/N] " answer
        else
            read -r -p "Установить необходимые зависимости? [y/N] " answer
        fi
        [[ "${answer,,}" == "y" || "${answer,,}" == "yes" ]] || return 1
    fi
    case "$distro" in
        arch) run_privileged pacman -S --needed "${packages[@]}" ;;
        kali|debian)
            run_privileged apt-get update && run_privileged apt-get install -y "${packages[@]}"
            ;;
    esac
}

shell_rc_file() {
    local shell_name="${1##*/}"
    case "$shell_name" in
        bash) printf '%s/.bashrc' "$HOME" ;;
        zsh) printf '%s/.zshrc' "$HOME" ;;
        *) return 1 ;;
    esac
}

path_contains() {
    case ":$1:" in *":$2:"*) return 0 ;; *) return 1 ;; esac
}

offer_path_update() {
    local bin_dir line shell_file answer=""
    bin_dir="$(cargo_bin_dir)"
    path_contains "$PATH" "$bin_dir" && return 0
    shell_file="$(shell_rc_file "${SHELL:-}" 2>/dev/null || true)"
    say "PAM Manager установлен, но $bin_dir отсутствует в PATH." \
        "PAM Manager is installed, but $bin_dir is not in PATH."
    if [[ -z "$shell_file" || ! -t 0 ]]; then
        say "Добавьте $bin_dir в PATH. Binary: $bin_dir/pam-manager" \
            "Add $bin_dir to PATH. Binary: $bin_dir/pam-manager"
        return 0
    fi
    if [[ "$LANGUAGE" == "en" ]]; then
        read -r -p "Add it to $shell_file? [y/N] " answer
    else
        read -r -p "Добавить путь в $shell_file? [y/N] " answer
    fi
    [[ "${answer,,}" == "y" || "${answer,,}" == "yes" ]] || return 0
    line="export PATH=\"$bin_dir:\$PATH\""
    if [[ ! -f "$shell_file" ]] || ! grep -Fqx "$line" "$shell_file"; then
        printf '\n%s\n' "$line" >> "$shell_file"
    fi
    say "PATH обновлён. Выполните: source $shell_file" \
        "PATH updated. Run: source $shell_file"
}

install_pam_manager() {
    local repository installed_binary
    if [[ "$EUID" -eq 0 ]]; then
        say "Установка из исходников предназначена для обычного пользователя." \
            "Source installs must run as an ordinary user."
        return 1
    fi
    if [[ -x /usr/bin/pacman ]] && /usr/bin/pacman -Qq pam-manager >/dev/null 2>&1; then
        say "Установлен пакет pacman. Для обновления скачайте новый пакет из GitHub Releases." \
            "A pacman package is installed. Download the new package from GitHub Releases to update."
        return 1
    fi
    if [[ -x /usr/bin/dpkg-query ]] &&
        [[ "$(/usr/bin/dpkg-query -W -f='${db:Status-Status}' pam-manager 2>/dev/null)" == installed ]]; then
        say "Установлен пакет Debian. Скачайте новый .deb из GitHub Releases." \
            "A Debian package is installed. Download the new .deb from GitHub Releases."
        return 1
    fi
    install_dependencies || return 1
    if local_source_available; then
        say "Установка из текущего source checkout..." \
            "Installing from the current source checkout..."
        cargo install --path "$SCRIPT_DIR" --locked --force || return 1
    else
        repository="$(canonical_repository)"
        if [[ -z "$repository" ]]; then
            say "Canonical GitHub repository не настроен; remote installation недоступна." \
                "The canonical GitHub repository is not configured; remote installation is unavailable."
            return 1
        fi
        say "Установка из $repository..." "Installing from $repository..."
        cargo install --git "$repository" --locked --force || return 1
    fi
    installed_binary="$(cargo_bin_dir)/pam-manager"
    if [[ ! -x "$installed_binary" ]]; then
        say "Cargo завершился, но binary не найден: $installed_binary" \
            "Cargo finished, but the binary was not found: $installed_binary"
        return 1
    fi
    printf '\n'
    "$installed_binary" --version || return 1
    printf '\n'
    say "PAM Manager установлен." "PAM Manager installed."
    say "Запуск:" "Run:"
    printf '  pam-manager\n'
    offer_path_update
}

check_environment() {
    local distro command state
    distro="$(detect_system)"
    say "Система: $(system_label "$distro")" "System: $(system_label "$distro")"
    for command in cargo rustc git udevadm blkid; do
        if command -v "$command" >/dev/null 2>&1; then state="ok"; else state="—"; fi
        printf '  %-10s %s\n' "$command" "$state"
    done
}

self_test() (
    set -e
    local temporary current_path current_script_dir
    temporary="$(mktemp -d)"
    trap 'rm -r -- "$temporary"' EXIT
    printf 'ID=arch\n' > "$temporary/arch"
    printf 'ID=kali\nID_LIKE=debian\n' > "$temporary/kali"
    printf 'ID=debian\n' > "$temporary/debian"
    printf 'ID=other\n' > "$temporary/unknown"
    [[ "$(PAM_MANAGER_OS_RELEASE="$temporary/arch" detect_system)" == "arch" ]]
    [[ "$(PAM_MANAGER_OS_RELEASE="$temporary/kali" detect_system)" == "kali" ]]
    [[ "$(PAM_MANAGER_OS_RELEASE="$temporary/debian" detect_system)" == "debian" ]]
    [[ "$(PAM_MANAGER_OS_RELEASE="$temporary/unknown" detect_system)" == "unknown" ]]
    [[ "$(shell_rc_file /bin/bash)" == "$HOME/.bashrc" ]]
    [[ "$(shell_rc_file /bin/zsh)" == "$HOME/.zshrc" ]]
    [[ "$(dependency_packages kali cargo)" == "cargo" ]]
    [[ "$(dependency_packages debian rustc)" == "rustc" ]]
    [[ "$(dependency_packages arch cargo)" == "rust" ]]
    [[ "$(canonical_repository)" == "$DEFAULT_REPOSITORY" ]]
    path_contains "/usr/bin:$HOME/.cargo/bin" "$HOME/.cargo/bin"
    ! path_contains "/usr/bin" "$HOME/.cargo/bin"
    current_path="$PATH"
    current_script_dir="$SCRIPT_DIR"
    SCRIPT_DIR=""
    PATH="$temporary"
    [[ "$(missing_commands)" == *"cargo"* ]]
    PATH="$current_path"
    SCRIPT_DIR="$current_script_dir"
    if command -v cargo >/dev/null 2>&1; then
        [[ "$(missing_commands)" != *"cargo"* ]]
    fi
    printf '%s\n' "install.sh self-test: ok"
)

if [[ "$SELF_TEST" -eq 1 ]]; then
    self_test
    exit $?
fi

if [[ ! -t 0 ]]; then
    install_pam_manager
    exit $?
fi

while true; do
    printf '\n'
    say "Установщик PAM Manager" "PAM Manager installer"
    say "Система: $(system_label "$(detect_system)")" \
        "System: $(system_label "$(detect_system)")"
    printf '\n'
    say "  1  Установить / обновить PAM Manager" "  1  Install / update PAM Manager"
    say "  2  Проверить окружение" "  2  Check environment"
    say "  0  Выход" "  0  Exit"
    printf '\n'
    if [[ "$LANGUAGE" == "en" ]]; then read -r -p "Select: " choice; else read -r -p "Выберите пункт: " choice; fi
    case "${choice,,}" in
        1) install_pam_manager ;;
        2) check_environment ;;
        0|q|quit) exit 0 ;;
        *) say "Выберите доступный пункт." "Choose an available item." ;;
    esac
done
