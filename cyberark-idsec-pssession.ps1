<#
.SYNOPSIS
    Authenticate to the CyberArk Identity Security Platform with the idsec CLI,
    retrieve a Windows account + password from the Vault, build a PSCredential,
    and open a remote PowerShell session on a target host with it.

.DESCRIPTION
    Flow:
      1. Authenticate the idsec CLI to the Identity Security Platform (ISPSS).
      2. Look up / retrieve the target account's username and secret from the Vault.
      3. Convert the retrieved secret into a [SecureString] and wrap it in a
         [PSCredential] object.
      4. Use that credential to start a New-PSSession (WinRM) to a target host.

    NOTE ON CLI SYNTAX:
      The idsec / CyberArk Identity Security CLI subcommands differ slightly by
      version. The calls below use the common verb/flag pattern; if your build
      names them differently, run `idsec --help` and adjust the three marked
      spots (LOGIN, RESOLVE ACCOUNT ID, RETRIEVE PASSWORD).

.NOTES
    Requires: idsec CLI on PATH, WinRM enabled/trusted to the target, and an
    account in the Vault whose platform allows programmatic password retrieval.
#>

[CmdletBinding()]
param(
    # --- CLI profile ---
    # Name of an existing idsec profile (holds tenant subdomain + login details).
    # If omitted, or if the named profile doesn't exist yet, the script prompts
    # interactively for the details and offers to save them as a new profile.
    [string] $ProfileName,

    # --- Target account to pull from the Vault ---
    [Parameter(Mandatory)] [string] $SafeName,           # Safe the account lives in
    [Parameter(Mandatory)] [string] $AccountName,        # account object name or search term
    [string] $Reason = 'Automated remote session via PowerShell',

    # --- Remote session target ---
    [Parameter(Mandatory)] [string] $TargetHost          # host to open the PSSession against
)

$ErrorActionPreference = 'Stop'

$script:ProfileArgs = @()   # set once we know which profile to use; appended to every call

function Invoke-Idsec {
    <# Run the idsec CLI and return parsed JSON (CLI should support --output json). #>
    param([Parameter(Mandatory)][string[]] $Args)

    $allArgs = $Args + $script:ProfileArgs
    Write-Verbose "idsec $($allArgs -join ' ')"
    $raw = & idsec @allArgs 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "idsec failed (exit $LASTEXITCODE): $raw"
    }
    if (-not $raw) { return $null }
    try   { return ($raw | ConvertFrom-Json) }
    catch { return $raw }   # fall back to raw text if the command isn't JSON
}

# ---------------------------------------------------------------------------
# 1. SELECT A PROFILE (or set one up) AND AUTHENTICATE THE CLI
# ---------------------------------------------------------------------------

function Test-IdsecProfile {
    <# Return $true if the named idsec profile already exists. #>
    param([Parameter(Mandatory)][string] $Name)
    try {
        # `profile show` (or `profiles show`) exits non-zero / errors if absent.
        & idsec profile show --profile $Name --output json 2>&1 | Out-Null
        return ($LASTEXITCODE -eq 0)
    } catch { return $false }
}

$useProfile = $null

if ($ProfileName -and (Test-IdsecProfile -Name $ProfileName)) {
    # --- Use the existing profile as-is ---
    $useProfile = $ProfileName
    Write-Host "Using existing idsec profile '$useProfile'."
}
else {
    # --- Guided setup: no profile given, or it doesn't exist yet ---
    if ($ProfileName) {
        Write-Host "Profile '$ProfileName' not found - let's set it up." -ForegroundColor Yellow
        $newProfileName = $ProfileName
    }
    else {
        Write-Host "No profile specified - let's configure the connection." -ForegroundColor Yellow
        $newProfileName = Read-Host "Name for this profile (blank = don't save, just log in once)"
    }

    $subdomain = Read-Host "Tenant subdomain (e.g. 'mycompany' for mycompany.cyberark.cloud)"
    $username  = Read-Host "Username"

    if ($newProfileName) {
        # Create a reusable profile; the CLI stores tenant + login details under it.
        Write-Host "Creating profile '$newProfileName'..."
        Invoke-Idsec @(
            'profile', 'create',
            '--profile',   $newProfileName,
            '--subdomain', $subdomain,
            '--username',  $username,
            '--output',    'json'
        ) | Out-Null
        $useProfile = $newProfileName
    }
    else {
        # One-off login with no saved profile: point subsequent calls at the tenant.
        $script:ProfileArgs = @('--subdomain', $subdomain, '--username', $username)
    }
}

# Route every later idsec call through the chosen profile.
if ($useProfile) { $script:ProfileArgs = @('--profile', $useProfile) }

# Authenticate. Let the CLI prompt interactively for password / MFA so no secret
# is typed as an argument, stored, or echoed.
Write-Host "Authenticating idsec..."
Invoke-Idsec @('login', '--output', 'json') | Out-Null
Write-Host "  authenticated." -ForegroundColor Green

try {
    # -----------------------------------------------------------------------
    # 2a. RESOLVE THE ACCOUNT ID  (search the Vault for the account)
    # -----------------------------------------------------------------------
    Write-Host "Resolving account '$AccountName' in safe '$SafeName'..."
    $accounts = Invoke-Idsec @(
        'accounts', 'list',
        '--safe',   $SafeName,
        '--search', $AccountName,
        '--output', 'json'
    )

    # Normalize: different CLI versions return an array or an object with .value
    $accountList = if ($accounts.value) { $accounts.value } else { $accounts }
    $account = $accountList | Select-Object -First 1
    if (-not $account) {
        throw "No account matching '$AccountName' found in safe '$SafeName'."
    }

    $accountId = $account.id
    $userName  = $account.userName
    # Qualify the username with its domain/address if present (DOMAIN\user)
    if ($account.platformAccountProperties.LogonDomain) {
        $userName = "$($account.platformAccountProperties.LogonDomain)\$userName"
    } elseif ($account.address -and $userName -notmatch '[\\@]') {
        $userName = "$($account.address)\$userName"
    }
    Write-Host "  found account id=$accountId user=$userName" -ForegroundColor Green

    # -----------------------------------------------------------------------
    # 2b. RETRIEVE THE PASSWORD  (just-in-time secret retrieval)
    # -----------------------------------------------------------------------
    Write-Host "Retrieving password from the Vault..."
    $pwResult = Invoke-Idsec @(
        'accounts', 'get-password',
        '--id',     $accountId,
        '--reason', $Reason,
        '--output', 'json'
    )
    # Some CLIs return the raw secret string, others {"password":"..."}.
    $plainPassword = if ($pwResult.password) { $pwResult.password } else { [string]$pwResult }
    if ([string]::IsNullOrEmpty($plainPassword)) {
        throw "Retrieved password was empty."
    }

    # -----------------------------------------------------------------------
    # 3. BUILD THE PSCREDENTIAL  (keep the secret out of plaintext variables)
    # -----------------------------------------------------------------------
    $securePassword = ConvertTo-SecureString -String $plainPassword -AsPlainText -Force
    $plainPassword  = $null   # drop the plaintext copy immediately
    $pwResult       = $null

    $credential = [System.Management.Automation.PSCredential]::new($userName, $securePassword)
    Write-Host "  PSCredential built for $($credential.UserName)." -ForegroundColor Green

    # -----------------------------------------------------------------------
    # 4. START A REMOTE SESSION WITH THE CREDENTIAL
    # -----------------------------------------------------------------------
    Write-Host "Opening PSSession to '$TargetHost'..."
    # Use -UseSSL / -Authentication as your environment requires. For non-domain
    # or IP targets, the host may need to be in WinRM TrustedHosts.
    $session = New-PSSession -ComputerName $TargetHost -Credential $credential -ErrorAction Stop

    Write-Host "  session opened (Id=$($session.Id), State=$($session.State))." -ForegroundColor Green

    # Example: run something in the session to prove it works.
    $who = Invoke-Command -Session $session -ScriptBlock { whoami; hostname }
    Write-Host "Remote identity / host:`n$($who -join "`n")"

    # --- do your real remote work here, e.g.: ---
    # Invoke-Command -Session $session -ScriptBlock { Get-Service 'W32Time' }
    # Enter-PSSession -Session $session   # for interactive use

    return $session
}
finally {
    # Clean up: close the session and log the CLI out so the token isn't left live.
    if ($session) {
        Write-Host "Closing session..."
        Remove-PSSession -Session $session -ErrorAction SilentlyContinue
    }
    try { Invoke-Idsec @('logout') | Out-Null } catch { }
}
