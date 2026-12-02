param(
    [string]$SecretFile = ""
)

$ErrorActionPreference = "Stop"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
New-Item -ItemType Directory -Path "$dir\dist", "$dir\secrets" -Force | Out-Null

if ($SecretFile -ne "") {
    if (-not (Test-Path $SecretFile)) { throw "SecretFile nao encontrado: $SecretFile" }
    Copy-Item $SecretFile "$dir\src\AppSecret.cs" -Force
    $text = Get-Content "$dir\src\AppSecret.cs" -Raw
    if ($text -match 'PairId\s*=\s*"([^"]+)"') { $pairId = $Matches[1] } else { throw "PairId nao encontrado em $SecretFile" }
} else {
    $bytes = New-Object byte[] 64
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $hex = ($bytes | ForEach-Object { "0x{0:X2}" -f $_ }) -join ", "

    $sha = [Security.Cryptography.SHA256]::Create()
    $fpBytes = $sha.ComputeHash($bytes)
    $fp = "{0:X2}{1:X2}{2:X2}{3:X2}" -f $fpBytes[0], $fpBytes[1], $fpBytes[2], $fpBytes[3]

    $machine = ($env:COMPUTERNAME -replace '[^A-Za-z0-9_-]', '')
    $date = Get-Date -Format "yyyyMMdd"
    $pairId = "${machine}_${date}_${fp}"

    $secretSource = @"
namespace CadeadoChave
{
    internal static class AppSecret
    {
        public const string PairId = "$pairId";
        public static readonly byte[] Key = new byte[] { $hex };
    }
}
"@
    Set-Content -Path "$dir\src\AppSecret.cs" -Value $secretSource -Encoding UTF8
    Set-Content -Path "$dir\secrets\AppSecret_$pairId.cs" -Value $secretSource -Encoding UTF8
}

$cadeadoOut = "$dir\dist\cadeado_$pairId.exe"
$chaveOut   = "$dir\dist\chave_$pairId.exe"

& $csc /nologo /optimize+ /out:"$cadeadoOut" "$dir\src\Cadeado.cs" "$dir\src\CryptoLock.cs" "$dir\src\AppSecret.cs"
if ($LASTEXITCODE -ne 0) { throw "Falha ao compilar cadeado." }
& $csc /nologo /optimize+ /out:"$chaveOut"   "$dir\src\Chave.cs"   "$dir\src\CryptoLock.cs" "$dir\src\AppSecret.cs"
if ($LASTEXITCODE -ne 0) { throw "Falha ao compilar chave." }

Write-Output "Par LOCK7 forjado com ID: $pairId"
Write-Output "  -> $cadeadoOut"
Write-Output "  -> $chaveOut"
Write-Output "  -> Backup do segredo: $dir\secrets\AppSecret_$pairId.cs"
