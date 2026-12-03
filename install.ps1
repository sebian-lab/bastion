$ErrorActionPreference = "Stop"
$installDir = Join-Path $env:USERPROFILE ".bastion\bin"
$dest = Join-Path $installDir "bastion.exe"
$url = "https://github.com/sebian-lab/bastion/releases/latest/download/bastion-windows-amd64.exe"

Write-Host "[1/3] Preparing $installDir..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $installDir | Out-Null

Write-Host "[2/3] Downloading Bastion binary..." -ForegroundColor Cyan
if (Get-Command curl.exe -ErrorAction SilentlyContinue) {
  & curl.exe -fL --progress-bar "$url" -o "$dest"
} else {
  $ProgressPreference = "Continue"
  Invoke-WebRequest -Uri $url -OutFile $dest
}

Write-Host "[3/3] Updating User PATH..." -ForegroundColor Cyan
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not (($userPath -split ';') -contains $installDir)) {
  [Environment]::SetEnvironmentVariable("Path", "$userPath;$installDir", "User")
  $env:Path += ";$installDir"
}

Write-Host "[OK] Bastion installed to $dest! Run 'bastion .' in any project." -ForegroundColor Green
