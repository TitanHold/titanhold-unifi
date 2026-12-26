# UniFi API Snippets - Windows PowerShell 5.1+
# Compatible with PowerShell 5.1 (no &&, no ??, preserves SystemDefault/TLS 1.3).
# Dot-source to load helper functions:  . .\scripts\snippets\powershell.ps1
# Never hardcode or print $env:UNIFI_API_KEY.

# Preserve OS SystemDefault (0) and existing protocols (including Tls13 when available).
if ([int][Net.ServicePointManager]::SecurityProtocol -ne 0) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    if ([Enum]::GetNames([Net.SecurityProtocolType]) -contains 'Tls13') {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls13
    }
}

function Assert-UniFiHttpsUrl {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if ($Url -match '[\x00-\x1F\x7F]') {
        throw "Invalid ${Label}: control characters are not allowed."
    }
    $trimmed = $Url.Trim()
    if ($trimmed -match '[\\?#]' -or $trimmed -match '\s') {
        throw "Invalid ${Label}: base URL must not contain query strings, fragments, backslashes, or whitespace."
    }
    $parsed = $null
    if (-not [Uri]::TryCreate($trimmed, [UriKind]::Absolute, [ref]$parsed)) {
        throw "Invalid ${Label}: expected an absolute https:// URL."
    }
    if ($parsed.Scheme -ne 'https') {
        throw "Invalid ${Label}: refusing non-HTTPS scheme '$($parsed.Scheme)'."
    }
    if (-not $parsed.Host) {
        throw "Invalid ${Label}: hostname is missing."
    }
    if ($parsed.UserInfo) {
        throw "Invalid ${Label}: URL must not contain embedded credentials."
    }
    if ($parsed.Query -or $parsed.Fragment) {
        throw "Invalid ${Label}: base URL must not contain query strings or fragments."
    }
    return $trimmed.TrimEnd('/')
}

function Assert-UniFiIdentifier {
    param(
        [Parameter(Mandatory = $true)][string]$Value,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if ($Value -match '[\x00-\x1F\x7F]') {
        throw "Invalid ${Label}: control characters are not allowed."
    }
    $clean = $Value.Trim()
    if (-not $clean -or $clean -eq '.' -or $clean -eq '..' -or $clean -notmatch '^[A-Za-z0-9._:@-]+$') {
        throw "Invalid ${Label}: expected [A-Za-z0-9._:@-]+ without path separators."
    }
    return $clean
}

function ConvertTo-UniFiSafeSubPath {
    param([Parameter(Mandatory = $true)][string]$SubPath)
    if ($SubPath -match '[\x00-\x1F\x7F]') {
        throw 'SubPath contains disallowed control characters.'
    }
    $trimmed = $SubPath.Trim()
    if ($trimmed.StartsWith('/')) {
        $trimmed = $trimmed.Substring(1)
    }
    if (-not $trimmed) {
        throw 'SubPath must not be empty.'
    }
    $cur = $trimmed
    for ($round = 0; $round -lt 8; $round++) {
        if ($cur -match '(?i)%(2e|2f|5c|7f|[01][0-9a-f])') {
            throw 'SubPath contains forbidden percent-encoded sequence.'
        }
        if ($cur -match '[\\?#]' -or $cur -match '[\x00-\x1F\x7F]') {
            throw 'SubPath contains disallowed characters.'
        }
        $nxt = [Uri]::UnescapeDataString($cur)
        if ($nxt -eq $cur) { break }
        $cur = $nxt
        if ($round -eq 7) {
            throw 'SubPath exceeded maximum URL-decoding depth.'
        }
    }
    $segments = $trimmed.Split('/')
    foreach ($seg in $segments) {
        if (-not $seg -or $seg -eq '.' -or $seg -eq '..') {
            throw 'SubPath must not contain empty, ".", or ".." segments.'
        }
        $decoded = [Uri]::UnescapeDataString($seg)
        if (-not $decoded -or $decoded -eq '.' -or $decoded -eq '..' -or $decoded -match '[/\\?#]') {
            throw 'SubPath contains disallowed traversal or separator segment.'
        }
    }
    return ($segments -join '/')
}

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
    $safeBase = Assert-UniFiHttpsUrl -Url $BaseUrl -Label 'BaseUrl'
    if ($Path -match '[\x00-\x1F\x7F]' -or $Path -match '[\\#]') {
        throw 'Invalid Path: control characters, backslashes, or fragments are not allowed.'
    }
    $qIndex = $Path.IndexOf('?')
    if ($qIndex -ge 0) {
        $rawPathPart = $Path.Substring(0, $qIndex)
        $rawQueryPart = $Path.Substring($qIndex + 1)
        if ($rawQueryPart -match '[?#\\]' -or $rawQueryPart -match '(?i)%(7f|[01][0-9a-f])') {
            throw 'Invalid Path: disallowed characters in query string.'
        }
        $safePathPart = ConvertTo-UniFiSafeSubPath -SubPath $rawPathPart
        $cleanPath = "/$safePathPart`?$rawQueryPart"
    } else {
        $safePathPart = ConvertTo-UniFiSafeSubPath -SubPath $Path
        $cleanPath = "/$safePathPart"
    }
    $uri = "$safeBase$cleanPath"
    $headers = Get-UniFiHeaders
    return Invoke-RestMethod -Method Get -Uri $uri -Headers $headers -MaximumRedirection 0 -TimeoutSec $TimeoutSec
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

function Get-UniFiIspMetrics {
    param(
        [ValidateSet('5m', '1h')][string]$MetricType = '1h',
        [string]$Duration = '7d'
    )
    $safeDuration = Assert-UniFiIdentifier -Value $Duration -Label 'duration'
    return Invoke-UniFiSiteManagerGet -Path "/v1/isp-metrics/${MetricType}?duration=$safeDuration"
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
    $safeConsole = Assert-UniFiIdentifier -Value $ConsoleId -Label 'ConsoleId'
    $cleanSub = ConvertTo-UniFiSafeSubPath -SubPath $SubPath
    $path = "/v1/connector/consoles/$safeConsole/proxy/$App/integration/v1/$cleanSub"
    return Invoke-UniFiSiteManagerGet -Path $path -TimeoutSec 25
}

function Get-UniFiLocalNetworkSites {
    param(
        [string]$ConsoleUrl = $env:UNIFI_CONSOLE_URL,
        [string]$LocalApiKey = $env:UNIFI_LOCAL_API_KEY
    )
    if (-not $ConsoleUrl -or -not $LocalApiKey) {
        throw 'Set UNIFI_CONSOLE_URL (e.g. https://192.168.1.1) and UNIFI_LOCAL_API_KEY.'
    }
    $safeConsole = Assert-UniFiHttpsUrl -Url $ConsoleUrl -Label 'ConsoleUrl'
    $headers = @{
        'Accept'    = 'application/json'
        'X-API-Key' = $LocalApiKey
    }
    $uri = "$safeConsole/proxy/network/integration/v1/sites"
    return Invoke-RestMethod -Method Get -Uri $uri -Headers $headers -MaximumRedirection 0 -TimeoutSec 15
}

function Get-UniFiAccessDoors {
    param(
        [string]$AccessUrl = $env:UNIFI_ACCESS_URL,
        [string]$AccessToken = $env:UNIFI_ACCESS_TOKEN
    )
    if (-not $AccessUrl -or -not $AccessToken) {
        throw 'Set UNIFI_ACCESS_URL (e.g. https://<console-ip>:12445) and UNIFI_ACCESS_TOKEN.'
    }
    $safeAccess = Assert-UniFiHttpsUrl -Url $AccessUrl -Label 'AccessUrl'
    $headers = @{
        'Accept'        = 'application/json'
        'Authorization' = "Bearer $AccessToken"
    }
    $uri = "$safeAccess/api/v1/developer/doors"
    return Invoke-RestMethod -Method Get -Uri $uri -Headers $headers -MaximumRedirection 0 -TimeoutSec 15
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
        [PSCredential]$Credential
    )
    if ($Credential) {
        $legacyUser = $Credential.UserName
        $legacyPass = $Credential.GetNetworkCredential().Password
    } else {
        $legacyUser = $env:UNIFI_LEGACY_USER
        $legacyPass = $env:UNIFI_LEGACY_PASS
    }
    if (-not $ConsoleUrl -or -not $legacyUser -or -not $legacyPass) {
        throw 'Set UNIFI_CONSOLE_URL and pass -Credential (or set UNIFI_LEGACY_USER and UNIFI_LEGACY_PASS).'
    }
    $safeConsole = Assert-UniFiHttpsUrl -Url $ConsoleUrl -Label 'ConsoleUrl'
    $safeSite = Assert-UniFiIdentifier -Value $Site -Label 'Site'
    $cleanSub = ConvertTo-UniFiSafeSubPath -SubPath $SubPath
    $loginBody = @{ username = $legacyUser; password = $legacyPass } | ConvertTo-Json -Compress
    $session = $null
    $loginResp = Invoke-WebRequest -Method Post -Uri "$safeConsole/api/auth/login" -ContentType 'application/json' -Body $loginBody -SessionVariable session -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 15
    $rawCsrf = $loginResp.Headers['X-CSRF-Token']
    $headers = @{ 'Accept' = 'application/json' }
    if ($rawCsrf) {
        $csrfList = @($rawCsrf)
        if ($csrfList.Count -gt 0 -and $csrfList[-1]) {
            $headers['X-CSRF-Token'] = [string]$csrfList[-1]
        }
    }
    return Invoke-RestMethod -Method Get -Uri "$safeConsole/proxy/network/api/s/$safeSite/$cleanSub" -WebSession $session -Headers $headers -MaximumRedirection 0 -TimeoutSec 15
}
