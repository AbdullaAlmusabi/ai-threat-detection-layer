$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $repoRoot
$script:ComposeFileArguments = @("-f", "docker-compose.yml")

function Invoke-Compose {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)

    & docker compose @script:ComposeFileArguments @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "docker compose $($Arguments -join ' ') failed with exit code $LASTEXITCODE."
    }
}

function Get-EnvValue {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$DefaultValue
    )

    $contents = [System.IO.File]::ReadAllText((Join-Path $repoRoot ".env"))
    $match = [regex]::Match($contents, "(?m)^{0}=(.*)$" -f [regex]::Escape($Name))
    if (-not $match.Success) {
        return $DefaultValue
    }

    return $match.Groups[1].Value.Trim().Trim('"').Trim("'")
}

function New-ApiToken {
    $bytes = New-Object byte[] 48
    $random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $random.GetBytes($bytes)
    }
    finally {
        $random.Dispose()
    }

    return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Ensure-LocalEnvironment {
    $envPath = Join-Path $repoRoot ".env"
    if (-not (Test-Path $envPath)) {
        $examplePath = Join-Path $repoRoot ".env.example"
        if (-not (Test-Path $examplePath)) {
            throw "Missing .env.example; cannot create the local environment file."
        }

        Copy-Item $examplePath $envPath
    }

    $lines = @(Get-Content -LiteralPath $envPath)
    $tokenLines = @(
        $lines | Where-Object {
            $_.StartsWith("API_AUTH_TOKEN=", [System.StringComparison]::Ordinal)
        }
    )
    $tokenValues = @(
        $tokenLines | ForEach-Object {
            $_.Substring("API_AUTH_TOKEN=".Length).Trim()
        }
    )
    $validTokens = @(
        $tokenValues | Where-Object {
            -not [string]::IsNullOrWhiteSpace($_) -and
            $_ -ne "replace-with-a-long-random-token"
        }
    )
    $createdToken = $validTokens.Count -eq 0
    if ($createdToken) {
        $token = New-ApiToken
    }
    else {
        $token = $validTokens[-1]
    }

    $needsUpdate = $tokenLines.Count -ne 1
    if ($tokenLines.Count -eq 1) {
        $needsUpdate = $tokenValues[0] -ne $token
    }
    if ($needsUpdate) {
        $normalizedLines = @(
            $lines | Where-Object {
                -not $_.StartsWith("API_AUTH_TOKEN=", [System.StringComparison]::Ordinal)
            }
        )
        $normalizedLines += "API_AUTH_TOKEN=$token"
        [System.IO.File]::WriteAllLines(
            $envPath,
            [string[]]$normalizedLines,
            ([System.Text.UTF8Encoding]::new($false))
        )

        if ($createdToken) {
            Write-Host "Created a local API token in .env (the token is not displayed)."
        }
        else {
            Write-Host "Normalized the API_AUTH_TOKEN entry in .env."
        }
    }

    $lines = @(Get-Content -LiteralPath $envPath)
    $sessionSecretLines = @(
        $lines | Where-Object {
            $_.StartsWith("SESSION_SECRET=", [System.StringComparison]::Ordinal)
        }
    )
    $sessionSecretValues = @(
        $sessionSecretLines | ForEach-Object {
            $_.Substring("SESSION_SECRET=".Length).Trim()
        }
    )
    $validSessionSecrets = @(
        $sessionSecretValues | Where-Object {
            -not [string]::IsNullOrWhiteSpace($_) -and
            $_ -ne "replace-with-a-long-random-session-secret"
        }
    )
    $createdSessionSecret = $validSessionSecrets.Count -eq 0
    if ($createdSessionSecret) {
        $sessionSecret = New-ApiToken
    }
    else {
        $sessionSecret = $validSessionSecrets[-1]
    }

    $needsSessionSecretUpdate = $sessionSecretLines.Count -ne 1
    if ($sessionSecretLines.Count -eq 1) {
        $needsSessionSecretUpdate = $sessionSecretValues[0] -ne $sessionSecret
    }
    if ($needsSessionSecretUpdate) {
        $normalizedLines = @(
            $lines | Where-Object {
                -not $_.StartsWith("SESSION_SECRET=", [System.StringComparison]::Ordinal)
            }
        )
        $normalizedLines += "SESSION_SECRET=$sessionSecret"
        [System.IO.File]::WriteAllLines(
            $envPath,
            [string[]]$normalizedLines,
            ([System.Text.UTF8Encoding]::new($false))
        )

        if ($createdSessionSecret) {
            Write-Host "Created a local session secret in .env (the secret is not displayed)."
        }
        else {
            Write-Host "Normalized the SESSION_SECRET entry in .env."
        }
    }
}

function Release-OllamaDefaultPort {
    $listeners = @(Get-NetTCPConnection -LocalPort 11434 -State Listen -ErrorAction SilentlyContinue)
    if ($listeners.Count -eq 0) {
        return
    }

    $proxyContainer = & docker compose @script:ComposeFileArguments ps --status running -q proxy
    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace(($proxyContainer -join ""))) {
        $publishedPorts = & docker port $proxyContainer 80/tcp
        if ($LASTEXITCODE -eq 0 -and $publishedPorts -match '127\.0\.0\.1:11434$') {
            try {
                $ready = Invoke-RestMethod -Uri "http://127.0.0.1:11434/health/ready" -TimeoutSec 3
            }
            catch {
                throw "The Compose gateway is bound to port 11434 but is not healthy: $($_.Exception.Message)"
            }

            if ($ready.status -eq "ready") {
                Write-Host "The guarded Compose gateway is already listening on port 11434."
                return
            }

            throw "The Compose gateway is bound to port 11434 but did not report ready."
        }
    }

    $listenerPid = [int]$listeners[0].OwningProcess
    $listenerProcess = Get-CimInstance Win32_Process -Filter "ProcessId = $listenerPid"
    if ($null -eq $listenerProcess) {
        throw "Port 11434 is occupied, but its owner could not be identified. No process was stopped."
    }

    $parentProcess = Get-CimInstance Win32_Process -Filter "ProcessId = $($listenerProcess.ParentProcessId)"
    $isOllamaServer =
        $listenerProcess.Name -ieq "ollama.exe" -and
        $listenerProcess.CommandLine -match '(?i)\bserve\b'

    if (-not $isOllamaServer) {
        throw "Port 11434 is owned by '$($listenerProcess.Name)' (PID $listenerPid), not a recognized Ollama server. No process was stopped."
    }

    $isOllamaDesktop = $null -ne $parentProcess -and $parentProcess.Name -ieq "ollama app.exe"
    if ($isOllamaDesktop) {
        Write-Host "Ollama Desktop currently owns port 11434 (app PID $($parentProcess.ProcessId), server PID $listenerPid)."
    }
    else {
        Write-Host "A local Ollama server owns port 11434 (server PID $listenerPid)."
    }

    $targetDescription = if ($isOllamaDesktop) { "server and Desktop app" } else { "server" }
    $confirmation = Read-Host ("Stop the identified Ollama {0} so the guarded Docker gateway can use port 11434? [y/N]" -f $targetDescription)
    if ($confirmation -notmatch '(?i)^y(es)?$') {
        throw "Startup cancelled. The local Ollama process was left running and the Docker stack was not started."
    }

    if ($isOllamaDesktop) {
        Stop-Process -Id ([int]$parentProcess.ProcessId) -ErrorAction Stop
    }
    Stop-Process -Id $listenerPid -ErrorAction SilentlyContinue

    $deadline = (Get-Date).AddSeconds(15)
    do {
        Start-Sleep -Milliseconds 500
        $stillListening = @(Get-NetTCPConnection -LocalPort 11434 -State Listen -ErrorAction SilentlyContinue)
    } while ($stillListening.Count -gt 0 -and (Get-Date) -lt $deadline)

    if ($stillListening.Count -gt 0) {
        throw "Port 11434 is still occupied after stopping the identified Ollama processes. No other process was stopped."
    }
}

function Ensure-Model {
    param([Parameter(Mandatory = $true)][string]$Model)

    $modelList = & docker compose @script:ComposeFileArguments exec -T ollama ollama list
    if ($LASTEXITCODE -ne 0) {
        throw "Could not list models in the Docker Ollama service."
    }

    $escapedModel = [regex]::Escape($Model)
    if ($modelList -match ("(?m)^\s*{0}\s" -f $escapedModel)) {
        Write-Host "Model already present: $Model"
        return
    }

    Write-Host "Pulling model $Model. The first download may take several minutes."
    & docker compose @script:ComposeFileArguments exec -T ollama ollama pull $Model
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to pull model '$Model'. Check the Docker Ollama logs and available disk space."
    }
}

function Warm-Model {
    param([Parameter(Mandatory = $true)][string]$Model)

    Write-Host "Preloading $Model without sending a chat prompt."
    $payload = [ordered]@{
        model = $Model
        prompt = ""
        stream = $false
        keep_alive = -1
    } | ConvertTo-Json -Compress
    $response = Invoke-RestMethod `
        -Uri "http://127.0.0.1:11434/api/generate" `
        -Method Post `
        -ContentType "application/json" `
        -Body $payload `
        -TimeoutSec 600

    if ($response.done -ne $true) {
        throw "Ollama did not finish preloading model '$Model'."
    }
}

function Wait-ForReady {
    $deadline = (Get-Date).AddMinutes(5)
    do {
        try {
            $ready = Invoke-RestMethod -Uri "http://127.0.0.1:11434/health/ready" -TimeoutSec 3
            if ($ready.status -eq "ready") {
                return
            }
        }
        catch {
            Start-Sleep -Seconds 3
        }
    } while ((Get-Date) -lt $deadline)

    throw "The guarded API did not become ready at http://127.0.0.1:11434. Inspect services with 'docker compose logs api proxy ollama'."
}

function Get-DockerRuntimeInfo {
    try {
        $output = & docker info --format '{{json .Runtimes}}' 2>&1
        $exitCode = $LASTEXITCODE
    }
    catch {
        return [pscustomobject]@{
            Available = $false
            RuntimeJson = $null
            Error = $_.Exception.Message
        }
    }

    if ($exitCode -eq 0) {
        return [pscustomobject]@{
            Available = $true
            RuntimeJson = ($output -join [Environment]::NewLine)
            Error = $null
        }
    }

    return [pscustomobject]@{
        Available = $false
        RuntimeJson = $null
        Error = ($output -join [Environment]::NewLine)
    }
}

function Get-DockerDesktopPath {
    $candidates = @()
    if (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) {
        $candidates += Join-Path $env:ProgramFiles "Docker\Docker\Docker Desktop.exe"
    }
    if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $candidates += Join-Path $env:LOCALAPPDATA "Programs\Docker\Docker Desktop.exe"
        $candidates += Join-Path $env:LOCALAPPDATA "Programs\DockerDesktop\Docker Desktop.exe"
    }

    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }

    return $null
}

function Ensure-DockerEngine {
    $engine = Get-DockerRuntimeInfo
    if ($engine.Available) {
        return $engine.RuntimeJson
    }

    $dockerDesktopPath = Get-DockerDesktopPath
    if ($null -eq $dockerDesktopPath) {
        throw "Docker's engine is unavailable and Docker Desktop was not found in its standard install locations. Start Docker Desktop manually, then rerun this script. Last check: $($engine.Error)"
    }

    if (-not (Get-Process -Name "Docker Desktop" -ErrorAction SilentlyContinue)) {
        Write-Host "Starting Docker Desktop and waiting for its engine."
        Start-Process -FilePath $dockerDesktopPath
    }
    else {
        Write-Host "Docker Desktop is open; waiting for its engine."
    }

    $deadline = (Get-Date).AddMinutes(5)
    do {
        Start-Sleep -Seconds 5
        $engine = Get-DockerRuntimeInfo
        if ($engine.Available) {
            Write-Host "Docker engine is ready."
            return $engine.RuntimeJson
        }
    } while ((Get-Date) -lt $deadline)

    throw "Docker Desktop did not make its engine available within 5 minutes. Check Docker Desktop and retry. Last check: $($engine.Error)"
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "Docker CLI was not found. Install Docker Desktop, then run this script again."
}

$dockerRuntimes = Ensure-DockerEngine

if ((Get-Command nvidia-smi -ErrorAction SilentlyContinue) -and $dockerRuntimes -match '"nvidia"\s*:') {
    $script:ComposeFileArguments += @("-f", "docker-compose.gpu.yml")
    Write-Host "NVIDIA GPU and Docker GPU runtime detected; enabling GPU acceleration for Ollama."
}
else {
    Write-Host "No supported NVIDIA GPU runtime detected; Ollama will use CPU inference."
    if (Get-Command nvidia-smi -ErrorAction SilentlyContinue) {
        Write-Warning "The host has NVIDIA tooling, but Docker does not advertise its NVIDIA runtime."
    }
}

Ensure-LocalEnvironment
Release-OllamaDefaultPort
Invoke-Compose -Arguments @("up", "--build", "-d")
Wait-ForReady

$generationModel = Get-EnvValue -Name "OLLAMA_MODEL" -DefaultValue "qwen3:4b"
Ensure-Model -Model $generationModel

$guardModel = $null
$guardEnabled = Get-EnvValue -Name "LLAMA_GUARD_ENABLED" -DefaultValue "true"
if ($guardEnabled -ieq "true") {
    $guardModel = Get-EnvValue -Name "LLAMA_GUARD_MODEL" -DefaultValue "llama-guard3:1b"
    Ensure-Model -Model $guardModel
}

Warm-Model -Model $generationModel
if ($null -ne $guardModel) {
    Warm-Model -Model $guardModel
}

$loadedModels = & docker compose @script:ComposeFileArguments exec -T ollama ollama ps
if ($LASTEXITCODE -ne 0) {
    throw "Could not verify the models loaded in the Ollama service."
}
$loadedModelText = $loadedModels -join [Environment]::NewLine
$modelsToVerify = @($generationModel)
if ($null -ne $guardModel) {
    $modelsToVerify += $guardModel
}
foreach ($model in $modelsToVerify) {
    $escapedModel = [regex]::Escape($model)
    if ($loadedModelText -notmatch ("(?m)^\s*{0}\s" -f $escapedModel)) {
        throw "Ollama did not keep model '$model' resident after preloading."
    }
}

Write-Host ""
Write-Host "Guarded Ollama endpoint: http://127.0.0.1:11434"
Write-Host "SOC dashboard:          http://127.0.0.1:8501"
Write-Host "Compatibility endpoint: http://127.0.0.1:8080"
Write-Host ""
Write-Host "Keep Ollama Desktop on the trusted local machine; the bridge does not verify end-user identity."
Write-Host "Opening the SOC dashboard in your default browser."
Start-Process -FilePath "http://127.0.0.1:8501"
