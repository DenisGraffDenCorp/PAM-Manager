#!/usr/bin/env bash
# Run inside a fresh disposable Kali client.
set -euo pipefail
[[ $EUID == 0 && ! -e /usr/bin/pam-manager ]]
package=(/packages/pam-manager*.deb)
[[ ${#package[@]} == 1 ]]
apt-get update
apt-get install -y --no-install-recommends xvfb xauth xdotool dbus openbox
apt-get install -y --install-recommends "${package[0]}"
! command -v cargo
! command -v rustc
test -r /usr/share/applications/io.github.denisgraffdencorp.PamManager.desktop
test -r /usr/share/polkit-1/actions/org.pam-manager.update.policy
cmp /usr/bin/pam-manager /usr/lib/pam-manager/pam-manager-usb
[[ $(stat -c '%u:%g:%a' /usr/lib/pam-manager/pam-manager-update) == 0:0:755 ]]
useradd -m tester
runuser -u tester -- env HOME=/home/tester GTK_A11Y=none GSK_RENDERER=cairo \
  LIBGL_ALWAYS_SOFTWARE=1 NO_COLOR=1 bash -euc '
    cd "$HOME"
    printf "0\n" | env -u DISPLAY -u WAYLAND_DISPLAY pam-manager --lang en > headless.log
    grep -Fq "Manage PAM" headless.log
    printf "0\n" | DISPLAY=:9876 pam-manager > unavailable-display.log
    grep -Fq "PAM Manager" unavailable-display.log
    timeout 45s xvfb-run -a dbus-run-session -- bash -euc '\''
      printf "0\n" | pam-manager --cli --lang en > forced-cli.log
      grep -Fq "Manage PAM" forced-cli.log
      pam-manager --lang en status > status.log
      grep -Fq "Status" status.log
      openbox > openbox.log 2>&1 &
      pam-manager > desktop.log 2>&1 &
      app=$!
      window=$(xdotool search --sync --onlyvisible --name "^PAM Manager$")
      xdotool windowactivate --sync "$window" key ctrl+q || true
      wait "$app"
      cat desktop.log
      ! grep -Eq "CRITICAL|panicked" desktop.log
    '\''
  '
if /usr/bin/pam-manager-gui; then exit 1; fi
