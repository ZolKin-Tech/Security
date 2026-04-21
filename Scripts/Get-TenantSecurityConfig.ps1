#Requires -Version 5.1
<#
.SYNOPSIS
    Collects security-related configuration from a Microsoft Cloud tenant
    (Entra ID / Microsoft 365 / Exchange Online / Defender / Intune / Azure / Purview)
    and exports each area as JSON files into a timestamped snapshot folder.

.DESCRIPTION
    Uses interactive (delegated) sign-in. Connects to:
      - Microsoft Graph                    (Entra ID, Intune, Defender Secure Score, SharePoint admin)
      - Exchange Online PowerShell         (Exchange / Defender for Office 365 policies)
      - Security & Compliance PowerShell   (Purview: DLP, sensitivity labels, retention, audit)
      - Az PowerShell                      (Azure subscriptions, Defender for Cloud plans, RBAC, Policy)

    For each topic, the result is written as:
        <OutputPath>\<Area>\<topic>.json

    Failures in any single topic are logged but do NOT abort the run, so you still
    get a partial snapshot if a module is missing or an account lacks a permission.

.PARAMETER OutputPath
    Root folder for the snapshot. Default:
        <script folder>\TenantSecuritySnapshot-yyyyMMdd-HHmmss

.PARAMETER Areas
    Which areas to collect. One or more of:
        EntraID, Exchange, Defender, IntuneAzurePurview, All
    Default: All

.PARAMETER SkipModuleInstall
    Do not attempt Install-Module for missing modules; just warn and skip the area.

.PARAMETER IncludeAzureRBAC
    Also enumerate role assignments on every Azure subscription. Can be slow
    in tenants with many subscriptions. Off by default.

.EXAMPLE
    .\Get-TenantSecurityConfig.ps1

.EXAMPLE
    .\Get-TenantSecurityConfig.ps1 -Areas EntraID,Exchange -OutputPath C:\Snapshots

.NOTES
    Minimum Entra ID roles for a reasonably complete snapshot (read-only):
        - Global Reader   (covers most tenant settings)
        - Security Reader (Defender / Purview read)
        - Reports Reader  (optional)
    For Azure: "Reader" on each subscription you want included.
#>

[CmdletBinding()]
param(
    [string] $OutputPath,

    [ValidateSet('EntraID','Exchange','Defender','IntuneAzurePurview','All')]
    [string[]] $Areas = @('All'),

    [switch] $SkipModuleInstall,

    [switch] $IncludeAzureRBAC
)

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

$script:StartTime = Get-Date
$timestamp        = $script:StartTime.ToString('yyyyMMdd-HHmmss')

if (-not $OutputPath) {
    $scriptDir  = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    $OutputPath = Join-Path $scriptDir "TenantSecuritySnapshot-$timestamp"
}

New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null

$script:LogFile = Join-Path $OutputPath 'run.log'
$script:Errors  = New-Object System.Collections.Generic.List[object]

if ($Areas -contains 'All') {
    $Areas = @('EntraID','Exchange','Defender','IntuneAzurePurview')
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

function Write-Log {
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string] $Message,
        [ValidateSet('INFO','WARN','ERROR','OK')][string] $Level = 'INFO'
    )
    $line = ('[{0}] [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message)
    $color = switch ($Level) {
        'WARN'  { 'Yellow' }
        'ERROR' { 'Red' }
        'OK'    { 'Green' }
        default { 'Gray' }
    }
    Write-Host $line -ForegroundColor $color
    Add-Content -Path $script:LogFile -Value $line
}

function Ensure-Folder {
    param([Parameter(Mandatory)][string] $Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
}

function Export-Json {
    <#
        Writes $Data to <OutputPath>\<Area>\<Topic>.json with a sensible depth.
        Also records a one-line summary entry in the inventory index.
    #>
    param(
        [Parameter(Mandatory)][string] $Area,
        [Parameter(Mandatory)][string] $Topic,
        [Parameter()]$Data,
        [int] $Depth = 10
    )
    $areaDir = Join-Path $OutputPath $Area
    Ensure-Folder $areaDir
    $path = Join-Path $areaDir ("{0}.json" -f $Topic)

    if ($null -eq $Data) { $Data = @() }

    try {
        $json = $Data | ConvertTo-Json -Depth $Depth -WarningAction SilentlyContinue
    } catch {
        # fall back to a shallower depth if deep serialization blew up
        $json = $Data | ConvertTo-Json -Depth 4 -WarningAction SilentlyContinue
    }

    Set-Content -Path $path -Value $json -Encoding UTF8

    $count = if ($Data -is [System.Collections.IEnumerable] -and $Data -isnot [string]) {
        @($Data).Count
    } else { 1 }

    Write-Log ("  + {0}/{1}.json  ({2} item(s))" -f $Area, $Topic, $count) 'OK'
}

function Invoke-Safely {
    <#
        Runs $Script, catches errors and logs them, writes an empty JSON file on
        failure so absent data is explicit rather than silently missing.
    #>
    param(
        [Parameter(Mandatory)][string]     $Area,
        [Parameter(Mandatory)][string]     $Topic,
        [Parameter(Mandatory)][scriptblock]$Script
    )
    try {
        $data = & $Script
        Export-Json -Area $Area -Topic $Topic -Data $data
    } catch {
        Write-Log ("  ! {0}/{1}: {2}" -f $Area, $Topic, $_.Exception.Message) 'ERROR'
        $script:Errors.Add([pscustomobject]@{
            Area    = $Area
            Topic   = $Topic
            Message = $_.Exception.Message
            Type    = $_.Exception.GetType().FullName
        })
        Export-Json -Area $Area -Topic $Topic -Data @{
            _error  = $_.Exception.Message
            _type   = $_.Exception.GetType().FullName
            _time   = (Get-Date).ToString('o')
        }
    }
}

function Ensure-Module {
    param(
        [Parameter(Mandatory)][string] $Name,
        [string] $MinimumVersion
    )
    $mod = Get-Module -ListAvailable -Name $Name |
           Sort-Object Version -Descending |
           Select-Object -First 1

    if ($mod) {
        if ($MinimumVersion -and $mod.Version -lt [version]$MinimumVersion) {
            Write-Log "Module $Name $($mod.Version) is below minimum $MinimumVersion." 'WARN'
        } else {
            return $true
        }
    }

    if ($SkipModuleInstall) {
        Write-Log "Module $Name not installed and -SkipModuleInstall set. Area will be skipped." 'WARN'
        return $false
    }

    try {
        Write-Log "Installing module $Name (CurrentUser scope)..." 'INFO'
        Install-Module -Name $Name -Scope CurrentUser -Force -AllowClobber -Repository PSGallery
        return $true
    } catch {
        Write-Log "Failed to install $Name : $($_.Exception.Message)" 'ERROR'
        return $false
    }
}

function Get-AllGraph {
    <#
        Wrapper for Invoke-MgGraphRequest that transparently follows @odata.nextLink.
        Returns an array of objects (may be empty).
    #>
    param(
        [Parameter(Mandatory)][string] $Uri,
        [ValidateSet('v1.0','beta')][string] $ApiVersion = 'v1.0'
    )
    $results = New-Object System.Collections.Generic.List[object]

    $fullUri = if ($Uri -match '^https?://') {
        $Uri
    } else {
        "https://graph.microsoft.com/$ApiVersion/$($Uri.TrimStart('/'))"
    }

    do {
        $resp = Invoke-MgGraphRequest -Method GET -Uri $fullUri -OutputType PSObject
        if ($null -ne $resp.PSObject.Properties['value']) {
            foreach ($v in $resp.value) { $results.Add($v) }
        } elseif ($null -ne $resp) {
            # Single-object response (no .value array)
            $results.Add($resp)
            break
        }
        $fullUri = $resp.'@odata.nextLink'
    } while ($fullUri)

    return ,$results.ToArray()
}

# ---------------------------------------------------------------------------
# Connections
# ---------------------------------------------------------------------------

function Connect-Graph {
    if (-not (Ensure-Module -Name 'Microsoft.Graph.Authentication')) { return $false }

    $scopes = @(
        'Directory.Read.All'
        'Policy.Read.All'
        'Policy.Read.ConditionalAccess'
        'RoleManagement.Read.Directory'
        'RoleManagement.Read.All'
        'AuditLog.Read.All'
        'Organization.Read.All'
        'Application.Read.All'
        'IdentityProvider.Read.All'
        'CrossTenantInformation.ReadBasic.All'
        'DeviceManagementConfiguration.Read.All'
        'DeviceManagementApps.Read.All'
        'DeviceManagementServiceConfig.Read.All'
        'SecurityEvents.Read.All'
        'SecurityActions.Read.All'
        'ThreatIndicators.Read.All'
        'SharePointTenantSettings.Read.All'
    )

    try {
        if (-not (Get-Module -Name 'Microsoft.Graph.Authentication')) {
            Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
        }
        Write-Log "Connecting to Microsoft Graph (interactive)..." 'INFO'
        # -NoWelcome only exists in Microsoft.Graph v2+. Fall back gracefully.
        $connectParams = @{ Scopes = $scopes; ErrorAction = 'Stop' }
        if ((Get-Command Connect-MgGraph).Parameters.ContainsKey('NoWelcome')) {
            $connectParams['NoWelcome'] = $true
        }
        Connect-MgGraph @connectParams | Out-Null
        $ctx = Get-MgContext
        Write-Log "Connected to Graph as $($ctx.Account) [$($ctx.TenantId)]" 'OK'
        return $true
    } catch {
        Write-Log "Graph connect failed: $($_.Exception.Message)" 'ERROR'
        return $false
    }
}

function Connect-EXO {
    if (-not (Ensure-Module -Name 'ExchangeOnlineManagement')) { return $false }
    try {
        # Reuse existing connection to avoid the "assembly already loaded" error on
        # second call (Connect-ExchangeOnline reloads native assemblies if reconnected)
        if (Get-Command Get-ConnectionInformation -ErrorAction SilentlyContinue) {
            $conn = @(Get-ConnectionInformation -ErrorAction SilentlyContinue |
                      Where-Object State -eq 'Connected')
            if ($conn.Count -gt 0) {
                Write-Log "Exchange Online: reusing existing session ($($conn[0].UserPrincipalName))." 'INFO'
                return $true
            }
        }
        if (-not (Get-Module -Name 'ExchangeOnlineManagement')) {
            Import-Module ExchangeOnlineManagement -ErrorAction Stop
        }
        Write-Log "Connecting to Exchange Online (interactive)..." 'INFO'
        Connect-ExchangeOnline -ShowBanner:$false -ErrorAction Stop | Out-Null
        Write-Log "Connected to Exchange Online." 'OK'
        return $true
    } catch {
        Write-Log "Exchange Online connect failed: $($_.Exception.Message)" 'ERROR'
        return $false
    }
}

function Connect-SCC {
    # Security & Compliance PowerShell ships inside ExchangeOnlineManagement
    if (-not (Ensure-Module -Name 'ExchangeOnlineManagement')) { return $false }
    try {
        # Reuse existing IPPS/compliance session to avoid assembly reload conflicts
        if (Get-Command Get-ConnectionInformation -ErrorAction SilentlyContinue) {
            $conn = @(Get-ConnectionInformation -ErrorAction SilentlyContinue |
                      Where-Object { $_.State -eq 'Connected' -and
                                     $_.ConnectionUri -like '*compliance*' })
            if ($conn.Count -gt 0) {
                Write-Log "Security & Compliance: reusing existing session." 'INFO'
                return $true
            }
        }
        if (-not (Get-Module -Name 'ExchangeOnlineManagement')) {
            Import-Module ExchangeOnlineManagement -ErrorAction Stop
        }
        Write-Log "Connecting to Security & Compliance (Purview, interactive)..." 'INFO'
        Connect-IPPSSession -ShowBanner:$false -ErrorAction Stop | Out-Null
        Write-Log "Connected to Security & Compliance." 'OK'
        return $true
    } catch {
        Write-Log "Security & Compliance connect failed: $($_.Exception.Message)" 'ERROR'
        return $false
    }
}

function Connect-Azure {
    if (-not (Ensure-Module -Name 'Az.Accounts')) { return $false }
    try {
        if (-not (Get-Module -Name 'Az.Accounts')) {
            Import-Module Az.Accounts -ErrorAction Stop
        }
        Write-Log "Connecting to Azure (interactive)..." 'INFO'
        Connect-AzAccount -ErrorAction Stop | Out-Null
        $ctx = Get-AzContext
        Write-Log "Connected to Azure as $($ctx.Account.Id) [tenant $($ctx.Tenant.Id)]" 'OK'
        return $true
    } catch {
        Write-Log "Azure connect failed: $($_.Exception.Message)" 'ERROR'
        return $false
    }
}

# ---------------------------------------------------------------------------
# Area: Entra ID (identity)
# ---------------------------------------------------------------------------

function Collect-EntraID {
    Write-Log "=== Entra ID ===" 'INFO'
    if (-not (Connect-Graph)) { return }

    # Tenant / org
    Invoke-Safely -Area 'EntraID' -Topic 'organization' -Script {
        Get-AllGraph -Uri 'organization'
    }
    Invoke-Safely -Area 'EntraID' -Topic 'subscribedSkus' -Script {
        Get-AllGraph -Uri 'subscribedSkus'
    }
    Invoke-Safely -Area 'EntraID' -Topic 'domains' -Script {
        Get-AllGraph -Uri 'domains'
    }

    # Identity policies
    Invoke-Safely -Area 'EntraID' -Topic 'authorizationPolicy' -Script {
        Get-AllGraph -Uri 'policies/authorizationPolicy'
    }
    Invoke-Safely -Area 'EntraID' -Topic 'identitySecurityDefaults' -Script {
        Get-AllGraph -Uri 'policies/identitySecurityDefaultsEnforcementPolicy'
    }
    Invoke-Safely -Area 'EntraID' -Topic 'authenticationMethodsPolicy' -Script {
        Get-AllGraph -Uri 'policies/authenticationMethodsPolicy'
    }
    Invoke-Safely -Area 'EntraID' -Topic 'authenticationStrengthPolicies' -Script {
        Get-AllGraph -Uri 'policies/authenticationStrengthPolicies'
    }
    Invoke-Safely -Area 'EntraID' -Topic 'crossTenantAccessPolicy' -Script {
        $default = Get-AllGraph -Uri 'policies/crossTenantAccessPolicy/default'
        $partners = Get-AllGraph -Uri 'policies/crossTenantAccessPolicy/partners'
        [pscustomobject]@{ default = $default; partners = $partners }
    }
    Invoke-Safely -Area 'EntraID' -Topic 'adminConsentRequestPolicy' -Script {
        Get-AllGraph -Uri 'policies/adminConsentRequestPolicy'
    }
    Invoke-Safely -Area 'EntraID' -Topic 'permissionGrantPolicies' -Script {
        Get-AllGraph -Uri 'policies/permissionGrantPolicies'
    }
    Invoke-Safely -Area 'EntraID' -Topic 'featureRolloutPolicies' -Script {
        Get-AllGraph -Uri 'policies/featureRolloutPolicies'
    }
    Invoke-Safely -Area 'EntraID' -Topic 'identityProviders' -Script {
        Get-AllGraph -Uri 'identity/identityProviders' -ApiVersion beta
    }
    Invoke-Safely -Area 'EntraID' -Topic 'externalIdentitiesPolicy' -Script {
        Get-AllGraph -Uri 'policies/externalIdentitiesPolicy' -ApiVersion beta
    }

    # Conditional Access
    Invoke-Safely -Area 'EntraID' -Topic 'conditionalAccessPolicies' -Script {
        Get-AllGraph -Uri 'identity/conditionalAccess/policies'
    }
    Invoke-Safely -Area 'EntraID' -Topic 'conditionalAccessNamedLocations' -Script {
        Get-AllGraph -Uri 'identity/conditionalAccess/namedLocations'
    }
    Invoke-Safely -Area 'EntraID' -Topic 'conditionalAccessAuthContexts' -Script {
        Get-AllGraph -Uri 'identity/conditionalAccess/authenticationContextClassReferences'
    }

    # Directory roles / role assignments
    Invoke-Safely -Area 'EntraID' -Topic 'directoryRoles' -Script {
        Get-AllGraph -Uri 'directoryRoles'
    }
    Invoke-Safely -Area 'EntraID' -Topic 'directoryRoleMembers' -Script {
        $roles = Get-AllGraph -Uri 'directoryRoles'
        foreach ($r in $roles) {
            $members = Get-AllGraph -Uri ("directoryRoles/{0}/members" -f $r.id)
            [pscustomobject]@{
                roleId          = $r.id
                displayName     = $r.displayName
                roleTemplateId  = $r.roleTemplateId
                description     = $r.description
                members         = $members
            }
        }
    }
    Invoke-Safely -Area 'EntraID' -Topic 'roleManagementAssignments' -Script {
        Get-AllGraph -Uri 'roleManagement/directory/roleAssignments'
    }
    Invoke-Safely -Area 'EntraID' -Topic 'roleManagementEligibility' -Script {
        # PIM eligible role assignments (Entra ID P2)
        Get-AllGraph -Uri 'roleManagement/directory/roleEligibilityScheduleInstances'
    }

    # Administrative units
    Invoke-Safely -Area 'EntraID' -Topic 'administrativeUnits' -Script {
        Get-AllGraph -Uri 'directory/administrativeUnits'
    }

    # Applications / service principals — high level counts and risky ones only
    Invoke-Safely -Area 'EntraID' -Topic 'applications' -Script {
        # Pull apps with key security-relevant fields only
        $select = 'id,appId,displayName,signInAudience,publisherDomain,createdDateTime,requiredResourceAccess,keyCredentials,passwordCredentials,web,api'
        Get-AllGraph -Uri ("applications?`$select={0}&`$top=999" -f $select)
    }
    Invoke-Safely -Area 'EntraID' -Topic 'servicePrincipals' -Script {
        $select = 'id,appId,displayName,accountEnabled,servicePrincipalType,appRoleAssignmentRequired,homepage,replyUrls,passwordCredentials,keyCredentials,tags'
        Get-AllGraph -Uri ("servicePrincipals?`$select={0}&`$top=999" -f $select)
    }

    # Directory settings (modern group / password rule templates)
    Invoke-Safely -Area 'EntraID' -Topic 'directorySettings' -Script {
        Get-AllGraph -Uri 'settings' -ApiVersion beta
    }
    Invoke-Safely -Area 'EntraID' -Topic 'groupSettings' -Script {
        Get-AllGraph -Uri 'groupSettings'
    }

    # Who is a guest / B2B state — client-side count to avoid needing ConsistencyLevel header
    Invoke-Safely -Area 'EntraID' -Topic 'guestUsersCount' -Script {
        $users = Get-AllGraph -Uri "users?`$filter=userType eq 'Guest'&`$select=id"
        [pscustomobject]@{ guestUsers = @($users).Count }
    }
}

# ---------------------------------------------------------------------------
# Area: Exchange Online & M365
# ---------------------------------------------------------------------------

function Collect-Exchange {
    Write-Log "=== Exchange Online & Microsoft 365 ===" 'INFO'
    if (-not (Connect-EXO)) { return }

    # Org-level Exchange config
    Invoke-Safely -Area 'Exchange' -Topic 'organizationConfig' -Script {
        Get-OrganizationConfig
    }
    Invoke-Safely -Area 'Exchange' -Topic 'adminAuditLogConfig' -Script {
        Get-AdminAuditLogConfig
    }
    Invoke-Safely -Area 'Exchange' -Topic 'authenticationPolicies' -Script {
        Get-AuthenticationPolicy
    }
    Invoke-Safely -Area 'Exchange' -Topic 'acceptedDomains' -Script {
        Get-AcceptedDomain
    }
    Invoke-Safely -Area 'Exchange' -Topic 'remoteDomains' -Script {
        Get-RemoteDomain
    }
    Invoke-Safely -Area 'Exchange' -Topic 'sharingPolicies' -Script {
        Get-SharingPolicy
    }
    Invoke-Safely -Area 'Exchange' -Topic 'owaMailboxPolicies' -Script {
        Get-OwaMailboxPolicy
    }
    Invoke-Safely -Area 'Exchange' -Topic 'roleAssignmentPolicies' -Script {
        Get-RoleAssignmentPolicy
    }
    Invoke-Safely -Area 'Exchange' -Topic 'transportRules' -Script {
        Get-TransportRule
    }
    Invoke-Safely -Area 'Exchange' -Topic 'transportConfig' -Script {
        Get-TransportConfig
    }
    Invoke-Safely -Area 'Exchange' -Topic 'hostedConnectionFilterPolicy' -Script {
        Get-HostedConnectionFilterPolicy
    }
    Invoke-Safely -Area 'Exchange' -Topic 'dkimSigningConfig' -Script {
        Get-DkimSigningConfig
    }

    # Anti-spam / anti-malware / anti-phish
    Invoke-Safely -Area 'Exchange' -Topic 'hostedContentFilterPolicy' -Script {
        Get-HostedContentFilterPolicy
    }
    Invoke-Safely -Area 'Exchange' -Topic 'hostedContentFilterRule' -Script {
        Get-HostedContentFilterRule
    }
    Invoke-Safely -Area 'Exchange' -Topic 'hostedOutboundSpamFilterPolicy' -Script {
        Get-HostedOutboundSpamFilterPolicy
    }
    Invoke-Safely -Area 'Exchange' -Topic 'hostedOutboundSpamFilterRule' -Script {
        Get-HostedOutboundSpamFilterRule
    }
    Invoke-Safely -Area 'Exchange' -Topic 'malwareFilterPolicy' -Script {
        Get-MalwareFilterPolicy
    }
    Invoke-Safely -Area 'Exchange' -Topic 'malwareFilterRule' -Script {
        Get-MalwareFilterRule
    }
    Invoke-Safely -Area 'Exchange' -Topic 'antiPhishPolicy' -Script {
        Get-AntiPhishPolicy
    }
    Invoke-Safely -Area 'Exchange' -Topic 'antiPhishRule' -Script {
        Get-AntiPhishRule
    }

    # User submission / report message settings
    Invoke-Safely -Area 'Exchange' -Topic 'reportSubmissionPolicy' -Script {
        Get-ReportSubmissionPolicy
    }
    Invoke-Safely -Area 'Exchange' -Topic 'reportSubmissionRule' -Script {
        Get-ReportSubmissionRule
    }

    # Tenant allow/block lists
    foreach ($type in 'Sender','Url','FileHash','IP') {
        $t = $type
        Invoke-Safely -Area 'Exchange' -Topic ("tenantAllowBlockList-$t") -Script {
            Get-TenantAllowBlockListItems -ListType $t
        }
    }
}

# ---------------------------------------------------------------------------
# Area: Defender (Microsoft Defender XDR)
# ---------------------------------------------------------------------------

function Collect-Defender {
    Write-Log "=== Microsoft Defender ===" 'INFO'

    # -- Defender for Office 365 policies live in Exchange Online --
    if (Connect-EXO) {
        Invoke-Safely -Area 'Defender' -Topic 'atpPolicyForO365' -Script {
            Get-AtpPolicyForO365
        }
        Invoke-Safely -Area 'Defender' -Topic 'safeLinksPolicy' -Script {
            Get-SafeLinksPolicy
        }
        Invoke-Safely -Area 'Defender' -Topic 'safeLinksRule' -Script {
            Get-SafeLinksRule
        }
        Invoke-Safely -Area 'Defender' -Topic 'safeAttachmentPolicy' -Script {
            Get-SafeAttachmentPolicy
        }
        Invoke-Safely -Area 'Defender' -Topic 'safeAttachmentRule' -Script {
            Get-SafeAttachmentRule
        }
        Invoke-Safely -Area 'Defender' -Topic 'atpBuiltInProtectionRule' -Script {
            Get-ATPBuiltInProtectionRule
        }
        Invoke-Safely -Area 'Defender' -Topic 'eopProtectionPolicyRule' -Script {
            Get-EOPProtectionPolicyRule
        }
        Invoke-Safely -Area 'Defender' -Topic 'atpProtectionPolicyRule' -Script {
            Get-ATPProtectionPolicyRule
        }
    }

    # -- Secure Score & controls via Graph --
    if (Connect-Graph) {
        Invoke-Safely -Area 'Defender' -Topic 'secureScoreLatest' -Script {
            Get-AllGraph -Uri 'security/secureScores?$top=1'
        }
        Invoke-Safely -Area 'Defender' -Topic 'secureScoreControlProfiles' -Script {
            Get-AllGraph -Uri 'security/secureScoreControlProfiles'
        }
    }
}

# ---------------------------------------------------------------------------
# Area: Intune, Azure & Purview
# ---------------------------------------------------------------------------

function Collect-IntuneAzurePurview {
    Write-Log "=== Intune / Azure / Purview ===" 'INFO'

    # -------------------- Intune (via Graph) --------------------
    if (Connect-Graph) {
        Invoke-Safely -Area 'Intune' -Topic 'deviceCompliancePolicies' -Script {
            Get-AllGraph -Uri 'deviceManagement/deviceCompliancePolicies'
        }
        Invoke-Safely -Area 'Intune' -Topic 'deviceConfigurations' -Script {
            Get-AllGraph -Uri 'deviceManagement/deviceConfigurations'
        }
        Invoke-Safely -Area 'Intune' -Topic 'configurationPolicies' -Script {
            Get-AllGraph -Uri 'deviceManagement/configurationPolicies' -ApiVersion beta
        }
        Invoke-Safely -Area 'Intune' -Topic 'enrollmentConfigurations' -Script {
            Get-AllGraph -Uri 'deviceManagement/deviceEnrollmentConfigurations'
        }
        Invoke-Safely -Area 'Intune' -Topic 'deviceCategories' -Script {
            Get-AllGraph -Uri 'deviceManagement/deviceCategories'
        }
        Invoke-Safely -Area 'Intune' -Topic 'conditionalAccessSettings' -Script {
            Get-AllGraph -Uri 'deviceManagement/conditionalAccessSettings'
        }
        Invoke-Safely -Area 'Intune' -Topic 'intuneTenantSettings' -Script {
            Get-AllGraph -Uri 'deviceManagement/settings'
        }
        Invoke-Safely -Area 'Intune' -Topic 'managedAppPolicies' -Script {
            Get-AllGraph -Uri 'deviceAppManagement/managedAppPolicies'
        }
        Invoke-Safely -Area 'Intune' -Topic 'iosManagedAppProtections' -Script {
            Get-AllGraph -Uri 'deviceAppManagement/iosManagedAppProtections'
        }
        Invoke-Safely -Area 'Intune' -Topic 'androidManagedAppProtections' -Script {
            Get-AllGraph -Uri 'deviceAppManagement/androidManagedAppProtections'
        }
        Invoke-Safely -Area 'Intune' -Topic 'windowsInformationProtectionPolicies' -Script {
            Get-AllGraph -Uri 'deviceAppManagement/windowsInformationProtectionPolicies'
        }

        # SharePoint Online tenant admin settings (via Graph)
        Invoke-Safely -Area 'SharePoint' -Topic 'sharePointTenantSettings' -Script {
            Get-AllGraph -Uri 'admin/sharepoint/settings'
        }
    }

    # -------------------- Azure subscriptions --------------------
    if (Connect-Azure) {
        $subs = @()
        Invoke-Safely -Area 'Azure' -Topic 'subscriptions' -Script {
            $script:AllSubs = Get-AzSubscription -ErrorAction Stop
            $script:AllSubs |
                Select-Object Name, Id, TenantId, State,
                              @{n='HomeTenantId';e={$_.HomeTenantId}},
                              @{n='SubscriptionPolicies';e={$_.SubscriptionPolicies}}
        }
        $subs = $script:AllSubs

        foreach ($s in $subs) {
            try { Set-AzContext -SubscriptionId $s.Id -ErrorAction Stop | Out-Null }
            catch {
                Write-Log "Cannot switch to subscription $($s.Name): $($_.Exception.Message)" 'WARN'
                continue
            }

            $safeName = ($s.Name -replace '[^\w\-]+','_')
            $subId    = $s.Id

            Invoke-Safely -Area 'Azure' -Topic ("defenderForCloud-plans-$safeName") -Script {
                Get-AzSecurityPricing -ErrorAction Stop |
                    Select-Object Name, PricingTier, SubPlan, FreeTrialRemainingTime, Extensions
            }
            Invoke-Safely -Area 'Azure' -Topic ("defenderForCloud-autoProvisioning-$safeName") -Script {
                Get-AzSecurityAutoProvisioningSetting -ErrorAction Stop
            }
            Invoke-Safely -Area 'Azure' -Topic ("defenderForCloud-securityContacts-$safeName") -Script {
                Get-AzSecurityContact -ErrorAction Stop
            }
            Invoke-Safely -Area 'Azure' -Topic ("defenderForCloud-workspaceSettings-$safeName") -Script {
                Get-AzSecurityWorkspaceSetting -ErrorAction Stop
            }
            Invoke-Safely -Area 'Azure' -Topic ("policyAssignments-$safeName") -Script {
                Get-AzPolicyAssignment -Scope ("/subscriptions/$subId") -ErrorAction Stop |
                    Select-Object Name,
                                  @{n='PolicyDefinitionId';e={$_.Properties.PolicyDefinitionId}},
                                  @{n='DisplayName';e={$_.Properties.DisplayName}},
                                  @{n='Scope';e={$_.Properties.Scope}},
                                  @{n='EnforcementMode';e={$_.Properties.EnforcementMode}},
                                  @{n='NotScopes';e={$_.Properties.NotScopes}}
            }

            if ($IncludeAzureRBAC) {
                Invoke-Safely -Area 'Azure' -Topic ("roleAssignments-$safeName") -Script {
                    Get-AzRoleAssignment -Scope ("/subscriptions/$subId") -ErrorAction Stop |
                        Select-Object RoleDefinitionName, DisplayName, SignInName,
                                      ObjectType, Scope, ObjectId
                }
            }
        }
    }

    # -------------------- Purview (Security & Compliance PS) --------------------
    if (Connect-SCC) {
        Invoke-Safely -Area 'Purview' -Topic 'dlpCompliancePolicies' -Script {
            Get-DlpCompliancePolicy
        }
        Invoke-Safely -Area 'Purview' -Topic 'dlpComplianceRules' -Script {
            Get-DlpComplianceRule
        }
        Invoke-Safely -Area 'Purview' -Topic 'sensitivityLabels' -Script {
            Get-Label
        }
        Invoke-Safely -Area 'Purview' -Topic 'sensitivityLabelPolicies' -Script {
            Get-LabelPolicy
        }
        Invoke-Safely -Area 'Purview' -Topic 'retentionCompliancePolicies' -Script {
            Get-RetentionCompliancePolicy
        }
        Invoke-Safely -Area 'Purview' -Topic 'retentionComplianceRules' -Script {
            Get-RetentionComplianceRule
        }
        Invoke-Safely -Area 'Purview' -Topic 'complianceTags' -Script {
            Get-ComplianceTag
        }
        Invoke-Safely -Area 'Purview' -Topic 'adminAuditLogConfig' -Script {
            Get-AdminAuditLogConfig
        }
        Invoke-Safely -Area 'Purview' -Topic 'unifiedAuditLogConfig' -Script {
            # UnifiedAuditLogIngestionEnabled lives on the org config
            Get-OrganizationConfig | Select-Object Name,
                UnifiedAuditLogIngestionEnabled, AuditDisabled
        }
    }
}

# ---------------------------------------------------------------------------
# Summary / cleanup
# ---------------------------------------------------------------------------

function Write-Summary {
    $summary = [pscustomobject]@{
        GeneratedAt       = $script:StartTime.ToString('o')
        FinishedAt        = (Get-Date).ToString('o')
        DurationSeconds   = [int]((Get-Date) - $script:StartTime).TotalSeconds
        Areas             = $Areas
        OutputPath        = $OutputPath
        ErrorCount        = $script:Errors.Count
        Errors            = $script:Errors
        ScriptVersion     = '1.0.0'
        PowerShellVersion = $PSVersionTable.PSVersion.ToString()
        Host              = $env:COMPUTERNAME
        User              = $env:USERNAME
    }
    $summary | ConvertTo-Json -Depth 6 |
        Set-Content -Path (Join-Path $OutputPath 'snapshot-summary.json') -Encoding UTF8

    Write-Log ""
    Write-Log ("Snapshot finished in {0}s with {1} error(s)." -f `
        $summary.DurationSeconds, $summary.ErrorCount) 'OK'
    Write-Log ("Output: {0}" -f $OutputPath) 'OK'
}

function Disconnect-All {
    try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch {}
    try { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } catch {}
    try { Disconnect-AzAccount -ErrorAction SilentlyContinue | Out-Null } catch {}
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

Write-Log "MS Cloud Tenant security snapshot starting" 'INFO'
Write-Log ("Output folder: {0}" -f $OutputPath) 'INFO'
Write-Log ("Areas: {0}" -f ($Areas -join ', ')) 'INFO'

try {
    if ($Areas -contains 'EntraID')             { Collect-EntraID }
    if ($Areas -contains 'Exchange')            { Collect-Exchange }
    if ($Areas -contains 'Defender')            { Collect-Defender }
    if ($Areas -contains 'IntuneAzurePurview')  { Collect-IntuneAzurePurview }
}
finally {
    Write-Summary
    Disconnect-All
}
