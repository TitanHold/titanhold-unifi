@{
    Severity = @('Error', 'Warning')
    ExcludeRules = @(
        'PSAvoidUsingWriteHost'
        # Preserve the 9 documented public plural snippet function names
        # (Get-UniFiHeaders/Hosts/Sites/Devices/IspMetrics/SdWanConfigs/
        # LocalNetworkSites/AccessDoors/InnerSpaceFloorPlans).
        'PSUseSingularNouns'
    )
    Rules = @{
        PSUseCompatibleSyntax = @{
            Enable = $true
            TargetVersions = @('5.1', '7.4')
        }
        PSAvoidUsingCmdletAliases = @{
            Enable = $true
        }
        PSAvoidUsingPlainTextForPassword = @{
            Enable = $true
        }
        PSAvoidUsingConvertToSecureStringWithPlainText = @{
            Enable = $true
        }
    }
}
