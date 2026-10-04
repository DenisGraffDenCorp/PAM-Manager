param([string]$Source = (Join-Path $env:USERPROFILE 'Desktop\PAM-Manager'))
$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'Sync-Project.ps1') -Source $Source
$command = 'set -eu; . /home/pamtest/.cargo/env; export CARGO_TARGET_DIR=/home/pamtest/pam-manager-build/target; cd /home/pamtest/pam-manager-build/current; cargo fmt --check; cargo check --locked; cargo test --locked --all-targets; cargo clippy --locked --all-targets --all-features -- -D warnings; bash -n install.sh; bash install.sh --self-test'
& ssh.exe -o BatchMode=yes -o ConnectTimeout=15 pam-manager-test $command
if ($LASTEXITCODE -ne 0) { throw "VM quality checks failed (exit $LASTEXITCODE)" }
