# UniFi API Snippets — Windows PowerShell 5.1+
# Compatible with PowerShell 5.1 (no &&, no ??, TLS 1.2 enforced).
# Dot-source to load helper functions:  . .\scripts\snippets\powershell.ps1
# Never hardcode or print $env:UNIFI_API_KEY.

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Get-UniFiHeaders {
    param(
        [string]$ApiKey = $env:UNIFI_API_KEY
    )
    if (-not $ApiKey) {
        throw 'UNIFI_API_KEY is not set in the environment.'
    }
    return @{
        'Accept'    = 'application/json'
        'X-API-Key' = $ApiKey
    }
}

function Invoke-UniFiSiteManagerGet {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$BaseUrl = 'https://api.ui.com',
        [int]$TimeoutSec = 25
    )
    $cleanPath = if ($Path.StartsWith('/')) { $Path } else { "/$Path" }
    $uri = "$($BaseUrl.TrimEnd('/'))$cleanPath"
    $headers = Get-UniFiHeaders
    return Invoke-RestMethod -Method Get -Uri $uri -Headers $headers -TimeoutSec $TimeoutSec
}

function Get-UniFiWhoAmI {
    return Invoke-UniFiSiteManagerGet -Path '/v1/whoami'
}

function Get-UniFiHosts {
    param([int]$PageSize = 50)
    return Invoke-UniFiSiteManagerGet -Path "/v1/hosts?pageSize=$PageSize"
}

function Get-UniFiSites {
    param([int]$PageSize = 50)
    return Invoke-UniFiSiteManagerGet -Path "/v1/sites?pageSize=$PageSize"
}

function Get-UniFiDevices {
    param([int]$PageSize = 50)
    return Invoke-UniFiSiteManagerGet -Path "/v1/devices?pageSize=$PageSize"
}

function Get-UniFiSdWanConfigs {
    return Invoke-UniFiSiteManagerGet -Path '/v1/sd-wan-configs'
}

function Invoke-UniFiCloudConnectorGet {
    param(
        [Parameter(Mandatory = $true)][string]$ConsoleId,
        [Parameter(Mandatory = $true)][ValidateSet('network', 'protect', 'access', 'talk', 'connect', 'innerspace')][string]$App,
        [Parameter(Mandatory = $true)][string]$SubPath
    )
    $cleanSub = $SubPath.TrimStart('/')
    if ($cleanSub -match '\.\.' -or $cleanSub -match '[\\?#]') {
        throw 'SubPath contains disallowed characters.'
    }
    $path = "/v1/connector/consoles/$ConsoleId/proxy/$App/integration/v1/$cleanSub"
    return Invoke-UniFiSiteManagerGet -Path $path -TimeoutSec 25
}

function Get-UniFiAccessDoors {
    param(
        [string]$AccessUrl = $env:UNIFI_ACCESS_URL,
        [string]$AccessToken = $env:UNIFI_ACCESS_TOKEN
    )
    if (-not $AccessUrl -or -not $AccessToken) {
        throw 'Set UNIFI_ACCESS_URL (e.g. https://<console-ip>:12445) and UNIFI_ACCESS_TOKEN.'
    }
    $headers = @{
        'Accept'        = 'application/json'
        'Authorization' = "Bearer $AccessToken"
    }
    $uri = "$($AccessUrl.TrimEnd('/'))/api/v1/developer/doors"
    return Invoke-RestMethod -Method Get -Uri $uri -Headers $headers -TimeoutSec 15
}

function Get-UniFiInnerSpaceFloorPlans {
    param([Parameter(Mandatory = $true)][string]$ConsoleId)
    return Invoke-UniFiCloudConnectorGet -ConsoleId $ConsoleId -App 'innerspace' -SubPath 'floor_plans'
}

function Invoke-UniFiLegacyGet {
    param(
        [Parameter(Mandatory = $true)][string]$SubPath,
        [string]$ConsoleUrl = $env:UNIFI_CONSOLE_URL,
        [string]$Site = $(if ($env:UNIFI_LEGACY_SITE) { $env:UNIFI_LEGACY_SITE } else { 'default' }),
        [string]$Username = $env:UNIFI_LEGACY_USER,
        [string]$Password = $env:UNIFI_LEGACY_PASS
    )
    if (-not $ConsoleUrl -or -not $Username -or -not $Password) {
        throw 'Set UNIFI_CONSOLE_URL, UNIFI_LEGACY_USER, and UNIFI_LEGACY_PASS.'
    }
    $base = $ConsoleUrl.TrimEnd('/')
    $loginBody = @{ username = $Username; password = $Password } | ConvertTo-Json -Compress
    $session = $null
    $loginResp = Invoke-WebRequest -Method Post -Uri "$base/api/auth/login" -ContentType 'application/json' -Body $loginBody -SessionVariable session -UseBasicParsing -TimeoutSec 15
    $csrf = $loginResp.Headers['X-CSRF-Token']
    $headers = @{ 'Accept' = 'application/json' }
    if ($csrf) { $headers['X-CSRF-Token'] = [string]$csrf }
    $cleanSub = $SubPath.TrimStart('/')
    return Invoke-RestMethod -Method Get -Uri "$base/proxy/network/api/s/$Site/$cleanSub" -WebSession $session -Headers $headers -TimeoutSec 15
}
