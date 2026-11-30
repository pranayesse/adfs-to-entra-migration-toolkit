# ADFS → Entra ID migration toolkit

A PowerShell module that:

1. **Exports** every ADFS relying party trust (and Web API application) with its claim rules, endpoints, access control policy and certificates to JSON.
2. **Scores** how ready each app is to move to Microsoft Entra ID, with blockers, warnings and Conditional Access suggestions.
3. **Generates** a matching Entra enterprise app config per app (identifier, reply URLs, SSO mode, claims mapping policy, group claims, assignment) and can **create** it through Microsoft Graph.

Works on Windows PowerShell 5.1 (the ADFS server) and PowerShell 7.

## Quick start

On the primary ADFS server, as a farm admin:

```powershell
Import-Module .\AdfsToEntra\AdfsToEntra.psd1
Invoke-AdfsToEntraAssessment -OutputPath C:\Temp\adfs-assessment
```

The export is read-only (only `Get-Adfs*` cmdlets) and never reads private keys. Copy the output folder off the server and open `report.html`.

To score an export somewhere else, or try the toolkit without ADFS:

```powershell
Invoke-AdfsToEntraAssessment -InventoryPath .\samples\sample-inventory.json -OutputPath .\out
```

Output:

| File | Contents |
| --- | --- |
| `inventory.json` | Raw ADFS export (only when exporting live) |
| `readiness.json` | Full scoring detail per relying party, including every parsed rule |
| `readiness.csv` | One row per relying party, for a spreadsheet |
| `report.html` | Summary with status, score, rule breakdown and findings |
| `entra-configs\*.json` | One Entra config per migratable app |

## Commands

| Command | What it does |
| --- | --- |
| `Export-AdfsRelyingPartyInventory` | Export trusts to an inventory object / JSON file |
| `Import-AdfsRelyingPartyInventory` | Load an inventory file |
| `ConvertFrom-AdfsClaimRuleSet` | Parse and classify a claim rule set (handy on its own) |
| `Get-EntraMigrationReadiness` | Score each relying party |
| `New-EntraEnterpriseAppConfig` | Build Entra configs from readiness results |
| `Invoke-AdfsToEntraAssessment` | All of the above, with report files |
| `Publish-EntraEnterpriseApp` | Create the enterprise app in Entra through Graph |

Step by step:

```powershell
$inv = Export-AdfsRelyingPartyInventory -Path .\adfs-inventory.json
$readiness = Get-EntraMigrationReadiness -Inventory $inv
$readiness | Sort-Object Score | Format-Table Name, Status, Score, Protocol
$readiness | New-EntraEnterpriseAppConfig -OutputPath .\entra-configs

# A single rule set
(Get-AdfsRelyingPartyTrust -Name 'HR Portal').IssuanceTransformRules |
    ConvertFrom-AdfsClaimRuleSet | Format-Table Name, Kind, EntraSupport
```

## How scoring works

Each relying party starts at 100.

| Finding | Effect |
| --- | --- |
| Claim rule Entra cannot express (custom/SQL attribute store, custom LDAP filter, `NOT EXISTS`, multiple conditions, request-context claims) | −20, **blocker** |
| SAML artifact binding | −20, **blocker** |
| Reply URL not HTTPS | −15, **blocker** |
| No ACS / WS-Fed endpoint and no metadata URL | −20, **blocker** |
| Rule that needs rework (regex, group → value, unmapped AD attribute, concatenation) | −5 each |
| Custom access control policy | −10 |
| Unsupported legacy authorization rule | −15 |
| Deny rule / additional MFA rule (→ Conditional Access) | −5 |
| Non-AD claims provider | −15 |
| OAuth/OIDC application group | −10 |
| WS-Fed, SHA-1 signing, token encryption | −5 each |

**Status**: `Ready` (≥ 80, no blockers), `NeedsWork` (50–79), `Blocked` (any blocker or < 50), `Disabled` (trust is off: decommission instead), `NotApplicable` (Office 365 / Device Registration trusts, which go away with the domain cutover).

The penalties live in `AdfsToEntra/Private/Readiness.ps1` (`$script:Penalty`) if you want to tune them.

### Claim rule classification

| Kind | Example | Entra |
| --- | --- | --- |
| `LdapAttributes` | `store = "Active Directory"`, `;mail,givenName;{0}` | Supported (mapped to `user.*`); unmapped attributes need a directory extension |
| `PassThrough` / `Transform` | `issue(claim = c)`, `Type = ..., Value = c.Value` | Supported, including NameID format |
| `StaticValue` | `=> issue(Type = "x", Value = "y")` | Supported (constant) |
| `Regex`, `Concatenation`, `GroupToClaim`, `FilteredPassThrough` | `RegExReplace(...)`, group SID → role | Needs a claims transformation, app role or claim condition |
| `CustomAttributeStore`, `Complex` | SQL store, `NOT EXISTS`, `c1 && c2` | Not supported |
| `PermitAll`, `PermitByGroup` | authorization rules | Assignment not required / required + assign groups |
| `Deny`, `RequireMfa`, `PermitConditional` | authorization / MFA rules | Conditional Access |

Rules that build on earlier ones (`add()` intermediate claims, a transform of an LDAP claim) resolve back to the original Entra attribute. Claims that ADFS issues only under a condition are never put in the claims mapping policy, where they would go to every user; they are listed as manual steps.

Access control policy templates map to assignments and Conditional Access, e.g. *Permit specific group* → assignment required + groups, *Permit everyone and require MFA from extranet access* → MFA outside trusted named locations.

## Generated config

Each `entra-configs\<app>.json` contains:

- `application`: `identifierUris`, `web.redirectUris`, `web.logoutUrl`, `groupMembershipClaims`, `optionalClaims` (group format: SID, `sam_account_name`, `emit_as_roles`, ...)
- `servicePrincipal`: `preferredSingleSignOnMode: saml`, `appRoleAssignmentRequired`
- `saml`: NameID format, signing certificate name, token encryption certificate
- `claimsMappingPolicy`: ready-to-post Graph definition
- `assignments.groups`, `conditionalAccess`: what to assign and which CA policies to build
- `manualSteps`: everything the toolkit could not do for you

## Creating the apps in Entra

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
Connect-MgGraph -Scopes Application.ReadWrite.All, Policy.ReadWrite.ApplicationConfiguration, Policy.Read.All

Get-ChildItem .\out\entra-configs\*.json | Publish-EntraEnterpriseApp -WhatIf
Get-Item '.\out\entra-configs\HR Portal.json' | Publish-EntraEnterpriseApp
```

For each config it instantiates the non-gallery app template, sets identifiers and reply URLs, switches the service principal to SAML, adds a signing certificate, and attaches the claims mapping policy. Blocked apps are skipped unless you pass `-AllowBlocked`. It does **not** assign users or create Conditional Access policies; it returns those as `GroupsToAssign` and `ConditionalAccessToBuild`.

After creating an app: download the new federation metadata / signing certificate, update the app (SP) to trust Entra, assign groups, test with a pilot user, then disable the ADFS trust.

## Testing against a lab ADFS

`lab/` holds nine relying parties covering the interesting cases (clean LDAP app, WS-Fed with groups, SQL store + artifact binding + http + SHA-1, token encryption, regex/`NOT EXISTS`/legacy authorization rules, unmapped attributes, a disabled trust, and the two Microsoft platform trusts). The same definitions drive the unit tests and `samples/sample-inventory.json`.

To load them into a **lab** farm:

```powershell
.\lab\New-LabRelyingParties.ps1 -WhatIf
.\lab\New-LabRelyingParties.ps1 -CreateMissingStores   # adds a dummy SQL store for "Legacy Payroll"
Invoke-AdfsToEntraAssessment -OutputPath C:\Temp\lab-assessment
.\lab\New-LabRelyingParties.ps1 -Remove                # clean up
```

Trusts are created with a `LAB - ` name prefix and suffixed identifiers. Create a `CONTOSO\Expense-Users` group (or edit `lab/LabRelyingParties.psd1`) first. ADFS may refuse the `http://` endpoint of "Legacy Payroll"; the script reports it and carries on.

## Running the tests

```powershell
Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser
Invoke-Pester ./tests
```

After changing the lab definitions, regenerate the sample with `.\lab\Build-SampleInventory.ps1`.

## Limits

- The claim rule parser covers the patterns ADFS rule templates produce and common custom rules. Anything it cannot read is marked `Unparsed` / `Unknown` and treated as a blocker, so review those by hand.
- AD attribute → Entra mapping assumes the attribute is synced by Entra Connect / Cloud Sync. Verify `objectGUID` → `onpremisesimmutableid` against what your app expects.
- Configs are a starting point. Test every app with a pilot group before cutting over.

## License

MIT
