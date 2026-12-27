# Requires -Version 7
# #2594 CI gate: the release `shamir-server.exe` of the node-e2e lane is
# installed as a real Windows service through its own CLI
# (`service install` / `service uninstall` — the binary owns `sc.exe create`
# and the write grants; this script only CHECKS the result), driven through
# SCM start/stop, polled over the observability `/healthz` HTTP endpoint and
# removed again. The point is the real `sc.exe`, `icacls` and the virtual
# account `NT SERVICE\shamir-server` path that no unit test exercises.
# A literal `%` and spaces in every path stress the `sc.exe` binPath parsing
# and the argument splitting. Cleanup runs in `finally`, every step
# best-effort, errors collected — a failed removal never skips the rest.
$ErrorActionPreference = 'Stop'

$bin = Join-Path $env:GITHUB_WORKSPACE 'target\release\shamir-server.exe'
if (-not (Test-Path -LiteralPath $bin)) { throw "missing server binary: $bin" }

# Layout the installer demands: the data dir must not hold the program or
# the configuration (service/mod.rs `windows_grants` refuses that), and the
# config must live OUTSIDE the data dir.
$root = Join-Path $env:RUNNER_TEMP 'svc 100% smoke'
$prog = Join-Path $root 'prog'
$conf = Join-Path $root 'conf'
$data = Join-Path $root 'd% dir'
New-Item -ItemType Directory -Force -Path $prog, $conf, $data | Out-Null
$server = Join-Path $prog 'shamir-server.exe'
Copy-Item -LiteralPath $bin -Destination $server

# `%` and spaces everywhere: they stress `sc.exe` binPath quoting and ktav
# scalar parsing (`::` forces the rest of the line into one literal string).
$config = Join-Path $conf 'server 100%.ktav'
$cert   = Join-Path $data 'cert.pem'
$key    = Join-Path $data 'key.pem'
$healthPort = 19094

$ktav = @"
data_dir:: $($data -replace '\\', '/')
logging: { level: warn }
kdf_defaults: {
    memory_kb: 19456
    time: 2
    parallelism: 1
    argon2_version: 19
}
listeners: [
    { kind: tcp, addr: 127.0.0.1:7331, profile: tls_exporter }
]
tls: {
    cert_path:: $($cert -replace '\\', '/')
    key_path:: $($key -replace '\\', '/')
}
observability: { addr: 127.0.0.1:$healthPort }
"@
Set-Content -LiteralPath $config -Value $ktav -Encoding utf8NoBOM

# The TLS material must exist BEFORE the service boots (the config validation
# refuses a missing pair). Git for Windows ships openssl on the runners.
& openssl.exe req -x509 -newkey rsa:2048 -nodes -days 3 `
    -subj '/CN=localhost' -keyout $key -out $cert
if ($LASTEXITCODE -ne 0) { throw "openssl failed: $LASTEXITCODE" }
if (-not (Test-Path -LiteralPath $cert) -or -not (Test-Path -LiteralPath $key)) {
    throw 'TLS material was not generated'
}

# The installer PRE-CREATES every grant target file (apply_grants), so the
# startup-error sidecar exists (empty) before the service ever starts:
# only non-empty content is a start failure. `with_extension` replaces
# `.ktav`, hence the base name without it.
$sidecar = Join-Path $conf 'server 100%.startup-error.log'

function Assert-True([bool]$condition, [string]$message) {
    if (-not $condition) { throw $message }
}

# `sc.exe query` exits 1060 (ERROR_SERVICE_DOES_NOT_EXIST) once removal
# succeeded — the proof that `service uninstall` really removed it.
function Assert-Removed {
    sc.exe query shamir-server > $null 2>&1
    Assert-True ($LASTEXITCODE -eq 1060) "service still registered (sc query exit $LASTEXITCODE)"
}

# HTTP GET against the observability listener, polled until 200 or deadline.
function Assert-Healthy {
    $deadline = (Get-Date).AddSeconds(90)
    while ($true) {
        Start-Sleep -Milliseconds 500
        if (Test-Path -LiteralPath $sidecar) {
            $len = (Get-Item -LiteralPath $sidecar).Length
            if ($len -gt 0) {
                throw "service wrote a startup error ($len bytes): $(Get-Content -LiteralPath $sidecar -Raw)"
            }
        }
        try {
            $resp = Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 `
                -Uri "http://127.0.0.1:$healthPort/healthz"
            if ($resp.StatusCode -eq 200) { return }
        } catch { }
        if ((Get-Date) -gt $deadline) { throw "service never answered /healthz" }
    }
}

function Wait-ScState([string]$state, [int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ($true) {
        Start-Sleep -Milliseconds 500
        $q = sc.exe query shamir-server | Out-String
        if ($q -match $state) { return }
        if ((Get-Date) -gt $deadline) { throw "service never reached ${state}: $q" }
    }
}

$errors = [System.Collections.Generic.List[string]]::new()

try {
    # The REAL installer: the server CLI creates the service (sc.exe create,
    # obj= NT SERVICE\shamir-server) and grants the write rights itself
    # (data dir recursive, log + startup-error sidecar). The script never
    # creates or grants on its own behalf here.
    & $server --config $config service install
    Assert-True ($LASTEXITCODE -eq 0) "service install failed: $LASTEXITCODE"

    # The virtual account only exists once the service is registered, so the
    # manual ACL steps of the operations guide run AFTER the install: read+
    # execute on the program folder, read on the config folder, and the TLS
    # material narrowed to read-only (inheritance off, so the installer's
    # recursive data-dir Modify grant cannot sneak M back onto the files).
    icacls.exe $prog /grant 'NT SERVICE\shamir-server:(OI)(CI)RX' > $null
    Assert-True ($LASTEXITCODE -eq 0) "icacls prog grant failed: $LASTEXITCODE"
    icacls.exe $conf /grant 'NT SERVICE\shamir-server:(OI)(CI)R' > $null
    Assert-True ($LASTEXITCODE -eq 0) "icacls conf grant failed: $LASTEXITCODE"
    foreach ($pem in @($cert, $key)) {
        icacls.exe $pem /inheritance:r /grant:r 'NT SERVICE\shamir-server:R' > $null
        Assert-True ($LASTEXITCODE -eq 0) "icacls narrow failed for ${pem}: $LASTEXITCODE"
        $dump = icacls.exe $pem | Out-String
        Assert-True ($dump.Contains('NT SERVICE\shamir-server:(R)')) "no read grant on ${pem}: $dump"
        Assert-True (-not $dump.Contains('shamir-server:(M)')) "key is not read-only: $dump"
    }

    # The result must show BOTH the percent and the virtual account.
    $qc = sc.exe qc shamir-server | Out-String
    Assert-True ($qc.Contains('%')) "binPath lost the percent: $qc"
    Assert-True ($qc.Contains('NT SERVICE\shamir-server')) "service account is not the virtual account: $qc"

    sc.exe start shamir-server > $null
    Assert-True ($LASTEXITCODE -eq 0) "sc.exe start failed: $LASTEXITCODE"
    Wait-ScState 'RUNNING' 60
    Assert-Healthy   # real HTTP GET /healthz, not a TCP dial

    sc.exe stop shamir-server > $null
    Assert-True ($LASTEXITCODE -eq 0) "sc.exe stop failed: $LASTEXITCODE"
    Wait-ScState 'STOPPED' 30
} finally {
    # Teardown: each step best-effort, errors collected, never early-return.
    try { sc.exe stop shamir-server > $null 2>&1 } catch { }
    try {
        & $server --config $config service uninstall
        if ($LASTEXITCODE -ne 0) { $errors.Add("service uninstall failed: $LASTEXITCODE") }
    } catch {
        $errors.Add("service uninstall threw: $_")
    }
    try { Assert-Removed } catch { $errors.Add("removal check: $_") }
    try {
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    } catch {
        $errors.Add("tree removal: $_")
    }
}

if ($errors.Count -gt 0) { throw ($errors -join "`n") }
Write-Host 'windows service smoke: passed'
