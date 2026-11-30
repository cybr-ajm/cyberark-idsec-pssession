# cyberark-idsec-pssession

Sample PowerShell script that uses the CyberArk Identity Security (`idsec`) CLI to:

1. **Authenticate** to the Identity Security Platform — using an existing idsec
   profile (`-ProfileName`), or an interactive guided setup (prompts for tenant
   subdomain + username, optionally saves a new profile) when none exists. Login
   itself is interactive so password/MFA is never passed as an argument.
2. **Retrieve a Windows account** (username + just-in-time password) from the Vault.
3. **Build a `PSCredential`** from the retrieved username/password, keeping the
   secret out of plaintext variables.
4. **Open a remote PowerShell session** (`New-PSSession` over WinRM) on a target
   host using that credential, and clean up (close session + CLI logout) on exit.

## Usage

```powershell
# Reuse a saved idsec profile:
./cyberark-idsec-pssession.ps1 -ProfileName prod-tenant `
    -SafeName WinServers -AccountName svc-admin -TargetHost web01.corp.local

# No profile yet — the script walks you through setup:
./cyberark-idsec-pssession.ps1 `
    -SafeName WinServers -AccountName svc-admin -TargetHost web01.corp.local
```

## Notes

- Requires the `idsec` CLI on `PATH`, WinRM reachable/trusted to the target, and
  a Vault account whose platform permits programmatic password retrieval.
- The `idsec` subcommand names and flags vary slightly by CLI version. The three
  spots that may need reconciling against your build — `profile show` /
  `profile create` / `login`, `accounts list`, and `accounts get-password` — are
  marked with comments in the script. Run `idsec --help` to confirm.
- This is sample/reference code — review and adapt before using in production.
