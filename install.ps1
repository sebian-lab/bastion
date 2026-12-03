$ErrorActionPreference = "Stop"
$installDir = Join-Path $env:USERPROFILE ".bastion\bin"
New-Item -ItemType Directory -Force -Path $installDir | Out-Null

$url = "https://github.com/sebian-lab/bastion/releases/latest/download/bastion-windows-amd64.exe"
$dest = Join-Path $installDir "bastion.exe"
Write-Host "Downloading Bastion from $url..."
Invoke-WebRequest -Uri $url -OutFile $dest

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not (($userPath -split ';') -contains $installDir)) {
  [Environment]::SetEnvironmentVariable("Path", "$userPath;$installDir", "User")
  $env:Path += ";$installDir"
}
Write-Host "Bastion installed to $dest! Run 'bastion .' in any project."
