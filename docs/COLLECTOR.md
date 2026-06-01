# Producing an Intune export for the analyzer

The analyzer is offline and read-only. It runs on an export file. Producing the
export requires Microsoft Graph access with at least `DeviceManagementConfiguration.Read.All`
(or `Policy.Read.All` for related policy types). This document shows the shape
the analyzer expects and how to fill it from Graph.

> Honesty note: the snippets below are provided as a documented starting point.
> They were not executed against a live tenant as part of building this tool.
> Validate them in your environment and grant only read scopes.

## Export schema

```json
{
  "tenant": "contoso.onmicrosoft.com",
  "aliasMap": { "Display Name In One Policy": "canonical_setting_id" },
  "groupMemberships": { "group:GUID": ["device:ID", "..."] },
  "policies": [
    {
      "id": "<policy guid>",
      "name": "<policy display name>",
      "type": "settingsCatalog | deviceConfiguration | endpointSecurity | administrativeTemplate | customOmaUri",
      "assignments": [{"target": "group:GUID | allDevices | allUsers", "intent": "apply | exclude"}],
      "settings": [{"id": "<settings-catalog id or OMA-URI path>", "alias": "<display name>", "value": "<value>"}]
    }
  ]
}
```

- `aliasMap` and `groupMemberships` are optional. `groupMemberships` enables
  device-level overlap; without it, overlap is computed at the group level.
- For Settings Catalog, `id` is the `settingDefinitionId`. For custom policies,
  `id` is the OMA-URI path (begins with `./`). Custom OMA-URI settings are the
  ones the native conflict report ignores.

## Relevant Graph endpoints (read-only)

- Settings Catalog: `GET /deviceManagement/configurationPolicies` and
  `.../configurationPolicies/{id}/settings`
- Templates and custom: `GET /deviceManagement/deviceConfigurations`
- Assignments: `.../configurationPolicies/{id}/assignments` and
  `.../deviceConfigurations/{id}/assignments`
- Group members (for device-level overlap): `GET /groups/{id}/members`

## PowerShell starting point (Microsoft Graph SDK)

```powershell
# Requires the Microsoft.Graph module and a read-only sign-in.
Connect-MgGraph -Scopes "DeviceManagementConfiguration.Read.All","Group.Read.All"

$policies = Get-MgBetaDeviceManagementConfigurationPolicy -All
$out = foreach ($p in $policies) {
    $settings = Get-MgBetaDeviceManagementConfigurationPolicySetting -DeviceManagementConfigurationPolicyId $p.Id
    [pscustomobject]@{
        id          = $p.Id
        name        = $p.Name
        type        = "settingsCatalog"
        assignments = @()   # fill from the assignments endpoint
        settings    = @()   # map settingDefinitionId + value from $settings
    }
}
@{ policies = $out } | ConvertTo-Json -Depth 12 | Out-File export.json -Encoding utf8
```

Flesh out `assignments` and `settings` for each policy type, then run:

```bash
python -m intuneconflict scan export.json
```
