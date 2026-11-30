# No StrictMode: ADFS object types differ (Web API apps lack SAML properties) and the
# converters read optional properties freely.

$private = @(Get-ChildItem -Path (Join-Path $PSScriptRoot 'Private\*.ps1') -ErrorAction SilentlyContinue)
$public = @(Get-ChildItem -Path (Join-Path $PSScriptRoot 'Public\*.ps1') -ErrorAction SilentlyContinue)

foreach ($file in $private + $public) {
    . $file.FullName
}

Export-ModuleMember -Function $public.BaseName
