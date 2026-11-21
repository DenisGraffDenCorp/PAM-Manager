param([string]$Source = (Join-Path $env:USERPROFILE 'Desktop\PAM-Manager'))
$ErrorActionPreference = 'Stop'
$sshArgs = @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', '-o', 'StrictHostKeyChecking=yes', '-o', "UserKnownHostsFile=$env:USERPROFILE/.ssh/pam-manager-test-known-hosts", '-i', "$env:USERPROFILE/.ssh/pam-manager-test")
$archive = Join-Path $env:TEMP ('pam-manager-source-' + [guid]::NewGuid().ToString('N') + '.tar.gz')
$fileList = "$archive.files"
$release = [guid]::NewGuid().ToString('N')
try {
    if (!(Test-Path -LiteralPath (Join-Path $Source 'Cargo.toml'))) { throw 'Cargo.toml missing in source' }
    # Archive files only. BSD tar can encode Windows read-only folder attributes
    # as 0555 modes that prevent GNU tar from writing their children as pamtest.
    $files = & git -C $Source -c core.quotePath=false ls-files --cached --others --exclude-standard --deduplicate
    if ($LASTEXITCODE -ne 0) { throw 'Could not list source files' }
    $files = @($files | Where-Object { Test-Path -LiteralPath (Join-Path $Source $_) -PathType Leaf })
    [IO.File]::WriteAllBytes($fileList, [Text.Encoding]::UTF8.GetBytes(($files -join "`0") + "`0"))
    & tar.exe -czf $archive --no-recursion -C $Source --null -T $fileList
    if ($LASTEXITCODE -ne 0) { throw 'Source archive failed' }
    & scp.exe @sshArgs -P 2222 $archive 'pamtest@127.0.0.1:/home/pamtest/pam-manager-upload.tar.gz'
    if ($LASTEXITCODE -ne 0) { throw 'Source upload failed' }
    # The VM only receives snapshots of the Windows working tree. Build artifacts stay outside source.
    # Receipt-time mtimes prevent stale Cargo reuse if host and VM clocks differ.
    $command = "set -eu; base=/home/pamtest/pam-manager-build; mkdir -p " + '$base/releases/' + $release + " " + '$base/target; tar --touch -xzf /home/pamtest/pam-manager-upload.tar.gz -C $base/releases/' + $release + '; test -f $base/releases/' + $release + '/Cargo.toml; test ! -e $base/releases/' + $release + '/.git; ln -s releases/' + $release + ' $base/current-next; mv -Tf $base/current-next $base/current; rm /home/pamtest/pam-manager-upload.tar.gz'
    & ssh.exe @sshArgs -p 2222 'pamtest@127.0.0.1' $command
    if ($LASTEXITCODE -ne 0) { throw 'Source extraction failed' }
    Write-Output "Transferred Windows working tree to VM release $release"
} finally {
    if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive }
    if (Test-Path -LiteralPath $fileList) { Remove-Item -LiteralPath $fileList }
}
