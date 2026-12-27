# Connects an app to your NHS account from this Windows computer.
# Everything it downloads goes in a temporary folder, which is deleted at the end.
param([string]$Link)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue' # Downloads are very slow with the progress bar.
$nodeVersion = '24.24.0'
$source = if ($env:NHS_LOGIN_SOURCE) { $env:NHS_LOGIN_SOURCE } else { 'https://github.com/gmph/nhs-login/archive/main.zip' }

$folder = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
New-Item -ItemType Directory $folder | Out-Null
try {
  Invoke-WebRequest -UseBasicParsing $source -OutFile "$folder\code.zip"
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  [IO.Compression.ZipFile]::ExtractToDirectory("$folder\code.zip", "$folder\code")
  $main = (Get-ChildItem "$folder\code\*\src\main.mjs").FullName

  # Use Node.js if it's here and new enough. If not, use a temporary copy from nodejs.org.
  $node = (Get-Command node -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
  if (-not $node -or [int]((& $node -p 'process.versions.node') -split '\.')[0] -lt 22) {
    Write-Host 'Getting ready...'
    $chip = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
    $name = "node-v$nodeVersion-win-$chip"
    Invoke-WebRequest -UseBasicParsing "https://nodejs.org/dist/v$nodeVersion/$name.zip" -OutFile "$folder\node.zip"
    [IO.Compression.ZipFile]::ExtractToDirectory("$folder\node.zip", "$folder\node")
    $node = "$folder\node\$name\node.exe"
  }
  & $node $main $Link
} finally {
  Remove-Item -Recurse -Force $folder
}
