<#
  Test de la SoD midPoint par l'API REST (Windows PowerShell 5.1+ / PowerShell 7).

  Usage (depuis la racine du projet) :
      .\scripts\test-sod.ps1
      .\scripts\test-sod.ps1 -Url http://localhost:8180/midpoint -Password 'MpAdm1n!2026'

  Résultat attendu :
      T1 Employee + Finance User         -> accepté (2xx)
      T2 Finance User + IT Administrator -> REFUSÉ (violation SoD)
      T3 Finance User + IAM Administrator-> REFUSÉ (violation SoD)
      T4 IT Administrator + IAM Admin    -> REFUSÉ (violation SoD)
      T5 IT Administrator seul           -> accepté mais EN ATTENTE d'approbation (202 ou 2xx + cas d'approbation)
  Les utilisateurs de test (sod.test.*) sont supprimés à la fin.
#>
param(
    [string]$Url = "http://localhost:8180/midpoint",
    [string]$User = "administrator",
    [string]$Password = ""
)

if (-not $Password) {
    $envFile = Join-Path (Split-Path $PSScriptRoot -Parent) ".env"
    if (Test-Path $envFile) {
        $line = Select-String -Path $envFile -Pattern '^MIDPOINT_ADMIN_PASSWORD=(.*)$' | Select-Object -First 1
        if ($line) { $Password = $line.Matches[0].Groups[1].Value }
    }
}
if (-not $Password) { Write-Error "Mot de passe administrateur introuvable : utilisez -Password"; exit 2 }

$api  = "$Url/ws/rest"
$auth = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${User}:${Password}"))
$hdr  = @{ Authorization = "Basic $auth"; Accept = "application/json" }

$ROLE = @{
    Employee = "8a1b0000-0000-4000-a000-000000000101"
    Finance  = "8a1b0000-0000-4000-a000-000000000102"
    ITOps    = "8a1b0000-0000-4000-a000-000000000103"
    ITAdmin  = "8a1b0000-0000-4000-a000-000000000104"
    IAMAdmin = "8a1b0000-0000-4000-a000-000000000105"
}

$created = @()

function New-TestUser([string]$name, [string[]]$roles) {
    $assign = @($roles | ForEach-Object { @{ targetRef = @{ oid = $_; type = "RoleType" } } })
    $body = @{ user = @{ name = $name; givenName = "SoD"; familyName = $name; assignment = $assign } } | ConvertTo-Json -Depth 8
    try {
        $r = Invoke-WebRequest -Uri "$api/users" -Method Post -Headers $hdr -ContentType "application/json" -Body $body -UseBasicParsing
        $oid = $null
        if ($r.Headers["Location"]) { $oid = ($r.Headers["Location"] -split "/")[-1] }
        return @{ Code = [int]$r.StatusCode; Oid = $oid; Msg = "" }
    } catch {
        $code = 0; $msg = $_.Exception.Message
        if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $msg = $_.ErrorDetails.Message }
        return @{ Code = $code; Oid = $null; Msg = $msg }
    }
}

function Show([string]$label, $res, [string]$expect) {
    $ok2xx = ($res.Code -ge 200 -and $res.Code -lt 300)
    $verdict = switch ($expect) {
        "accept" { if ($ok2xx) { "PASS" } else { "FAIL" } }
        "refuse" { if (-not $ok2xx) { "PASS" } else { "FAIL" } }
        "pending" { if ($ok2xx) { "VERIF" } else { "FAIL" } }
    }
    $color = @{ PASS = "Green"; FAIL = "Red"; VERIF = "Yellow" }[$verdict]
    Write-Host ("[{0}] {1}  (HTTP {2})" -f $verdict, $label, $res.Code) -ForegroundColor $color
    if ($res.Msg) { Write-Host ("       " + ($res.Msg.Substring(0, [Math]::Min(300, $res.Msg.Length)))) -ForegroundColor DarkGray }
    if ($res.Oid) { $script:created += $res.Oid }
    if ($verdict -eq "VERIF") { Write-Host "       -> à confirmer dans l'interface : My cases / Cases (demande d'approbation ouverte)" -ForegroundColor DarkGray }
}

Write-Host "== Test SoD midPoint ($api) ==" -ForegroundColor Cyan
Show "T1 Employee + Finance User"            (New-TestUser "sod.test.t1" @($ROLE.Employee, $ROLE.Finance)) "accept"
Show "T2 Finance User + IT Administrator"    (New-TestUser "sod.test.t2" @($ROLE.Finance, $ROLE.ITAdmin))   "refuse"
Show "T3 Finance User + IAM Administrator"   (New-TestUser "sod.test.t3" @($ROLE.Finance, $ROLE.IAMAdmin))  "refuse"
Show "T4 IT Administrator + IAM Administrator" (New-TestUser "sod.test.t4" @($ROLE.ITAdmin, $ROLE.IAMAdmin)) "refuse"
Show "T5 IT Administrator seul (approbation)" (New-TestUser "sod.test.t5" @($ROLE.ITAdmin))                  "pending"

Write-Host "`n== Nettoyage ==" -ForegroundColor Cyan
foreach ($oid in $created) {
    try { Invoke-WebRequest -Uri "$api/users/$oid" -Method Delete -Headers $hdr -UseBasicParsing | Out-Null; Write-Host "supprimé $oid" }
    catch { Write-Host "non supprimé $oid : $($_.Exception.Message)" -ForegroundColor DarkYellow }
}