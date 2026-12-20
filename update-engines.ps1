<#
.SYNOPSIS
  Refreshes all bundled portable scanner binaries in ./bin and official semgrep-rules from GitHub releases.
#>
param(
  [switch]$IncludeCodeQL
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$base = $PSScriptRoot
$binDir = Join-Path $base "bin"
$tmpDir = Join-Path $base "_tmp_update"
New-Item -ItemType Directory -Force -Path $binDir, $tmpDir | Out-Null

function Get-LatestAsset($repo, $pattern) {
  $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers @{"User-Agent"="BASTION-updater"}
  $asset = $rel.assets | Where-Object { $_.name -match $pattern } | Select-Object -First 1
  if (-not $asset) { throw "No asset matching $pattern in $repo" }
  return @{ Url = $asset.browser_download_url; Tag = $rel.tag_name }
}

$targets = @(
  @{ Name="biome";       Repo="biomejs/biome";           Pattern="^biome-win32-x64\.exe$";               Direct=$true;  Filter="biome.exe";       CopyDlls=$false },
  @{ Name="osv-scanner"; Repo="google/osv-scanner";      Pattern="osv-scanner_windows_amd64\.exe$";      Direct=$true;  Filter="osv-scanner.exe"; CopyDlls=$false },
  @{ Name="ruff";        Repo="astral-sh/ruff";          Pattern="ruff-x86_64-pc-windows-msvc\.zip$";    Direct=$false; Filter="ruff.exe";        CopyDlls=$false },
  @{ Name="oxlint";      Repo="oxc-project/oxc";         Pattern="oxlint-x86_64-pc-windows-msvc\.zip$";  Direct=$false; Filter="*.exe";           CopyDlls=$false },
  @{ Name="gitleaks";    Repo="gitleaks/gitleaks";       Pattern="windows_x64\.zip$";                    Direct=$false; Filter="gitleaks.exe";    CopyDlls=$false },
  @{ Name="trivy";       Repo="aquasecurity/trivy";      Pattern="windows-64bit\.zip$";                  Direct=$false; Filter="trivy.exe";       CopyDlls=$false },
  @{ Name="scc";         Repo="boyter/scc";              Pattern="scc_Windows_x86_64\.zip$";             Direct=$false; Filter="scc.exe";         CopyDlls=$false },
  @{ Name="nuclei";      Repo="projectdiscovery/nuclei"; Pattern="nuclei_.*_windows_amd64\.zip$";        Direct=$false; Filter="nuclei.exe";      CopyDlls=$false },
  @{ Name="katana";      Repo="projectdiscovery/katana"; Pattern="katana_.*_windows_amd64\.zip$";        Direct=$false; Filter="katana.exe";      CopyDlls=$false },
  @{ Name="ls-lint";     Repo="loeffel-io/ls-lint";      Pattern="^ls-lint-windows-amd64\.exe$";         Direct=$true;  Filter="ls-lint.exe";     CopyDlls=$false },
  @{ Name="opengrep";    Repo="opengrep/opengrep";       Pattern="opengrep_windows_x86\.zip$";           Direct=$false; Filter="*.exe";           CopyDlls=$true }
)

$manifest = @()
foreach ($t in $targets) {
  $a = Get-LatestAsset $t.Repo $t.Pattern
  Write-Host "Updating $($t.Name) -> $($a.Tag)..."
  $dest = Join-Path $binDir "$($t.Name).exe"
  if ($t.Direct) {
    & curl.exe -fsSL $a.Url -o $dest
  } else {
    $zip = Join-Path $tmpDir "$($t.Name).zip"
    $ext = Join-Path $tmpDir $t.Name
    & curl.exe -fsSL $a.Url -o $zip
    Expand-Archive -Path $zip -DestinationPath $ext -Force
    Get-ChildItem $ext -Recurse -Filter $t.Filter | Select-Object -First 1 | Copy-Item -Destination $dest -Force
    if ($t.CopyDlls) {
      Get-ChildItem $ext -Recurse -Filter "*.dll" | Copy-Item -Destination $binDir -Force
    }
  }
  $manifest += [PSCustomObject]@{ Tool=$t.Name; Repo=$t.Repo; Version=$a.Tag; Binary="$($t.Name).exe" }
}

# Portable Cppcheck unpack via msiexec /a
$cpp = Get-LatestAsset "danmar/cppcheck" "x64-Setup\.msi$"
Write-Host "Updating cppcheck -> $($cpp.Tag)..."
& curl.exe -fsSL $cpp.Url -o "$tmpDir\cppcheck.msi"
Start-Process -FilePath "msiexec.exe" -ArgumentList "/a `"$tmpDir\cppcheck.msi`" /qn TARGETDIR=`"$tmpDir\cpp_out`"" -Wait
$cppExe = Get-ChildItem "$tmpDir\cpp_out" -Recurse -Filter "cppcheck.exe" | Select-Object -First 1
if ($cppExe) {
  $cppDst = Join-Path $binDir "cppcheck"
  New-Item -ItemType Directory -Force -Path $cppDst | Out-Null
  Copy-Item "$($cppExe.DirectoryName)\*" -Destination $cppDst -Recurse -Force
  $manifest += [PSCustomObject]@{ Tool="cppcheck"; Repo="danmar/cppcheck"; Version=$cpp.Tag; Binary="cppcheck\cppcheck.exe" }
}

if ($IncludeCodeQL -or (Test-Path (Join-Path $binDir "codeql\codeql.exe"))) {
  $cql = Get-LatestAsset "github/codeql-cli-binaries" "codeql-win64\.zip$"
  Write-Host "Updating codeql -> $($cql.Tag)..."
  & curl.exe -fsSL $cql.Url -o "$tmpDir\codeql.zip"
  $cqlDst = Join-Path $binDir "codeql"
  if (Test-Path $cqlDst) { Remove-Item -Recurse -Force $cqlDst }
  Expand-Archive -Path "$tmpDir\codeql.zip" -DestinationPath "$tmpDir\cql_ext" -Force
  if (Test-Path "$tmpDir\cql_ext\codeql") { Move-Item "$tmpDir\cql_ext\codeql" $cqlDst } else { Move-Item "$tmpDir\cql_ext" $cqlDst }
  $manifest += [PSCustomObject]@{ Tool="codeql"; Repo="github/codeql-cli-binaries"; Version=$cql.Tag; Binary="codeql\codeql.exe" }
}

# Official semgrep/semgrep-rules
Write-Host "Updating semgrep/semgrep-rules..."
$rulesDir = Join-Path $base "semgrep-rules"
if (Test-Path $rulesDir) { Remove-Item -Recurse -Force $rulesDir }
New-Item -ItemType Directory -Force -Path $rulesDir | Out-Null
& curl.exe -fsSL "https://github.com/semgrep/semgrep-rules/archive/refs/heads/develop.tar.gz" -o "$tmpDir\semgrep-rules.tar.gz"
& tar.exe -xzf "$tmpDir\semgrep-rules.tar.gz" -C $tmpDir
$extracted = Get-ChildItem $tmpDir -Directory -Filter "semgrep-rules-*" | Select-Object -First 1
foreach ($lang in @("c","cpp","rust","javascript","typescript","python","java","dockerfile","html")) {
  $src = Join-Path $extracted.FullName $lang
  if (Test-Path $src) { Copy-Item -Path $src -Destination (Join-Path $rulesDir $lang) -Recurse -Force }
}
Get-ChildItem $rulesDir -Recurse -File | Where-Object { $_.Extension -notin @(".yml", ".yaml") } | Remove-Item -Force

Remove-Item -Recurse -Force $tmpDir
$manifest | ConvertTo-Json | Out-File (Join-Path $base "engines.json") -Encoding utf8
Write-Host "All engines updated successfully!"
