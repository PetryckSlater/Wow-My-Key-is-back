$ErrorActionPreference = "Stop"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path

# Garante que existe um par forjado
powershell -ExecutionPolicy Bypass -File "$dir\forjar.ps1" | Out-Null
$appText = Get-Content "$dir\src\AppSecret.cs" -Raw
$pairId = ([regex]::Match($appText, 'PairId\s*=\s*"([^"]+)"')).Groups[1].Value
$cadeadoExe = "$dir\dist\cadeado_$pairId.exe"
$chaveExe   = "$dir\dist\chave_$pairId.exe"

Add-Type -Path @("$dir\src\CryptoLock.cs", "$dir\src\Chave.cs", "$dir\src\AppSecret.cs")
$tdir = Join-Path $env:TEMP ("cadeado_suite_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tdir | Out-Null

function Assert($cond, $msg) { if (-not $cond) { throw "FALHA: $msg" } }

try {
    # 1. Roundtrip HTML/PDF + Fingerprint consistente + Senha de leitura aleatoria (192b)
    $html = Join-Path $tdir "doc.html"
    $pdf  = Join-Path $tdir "doc.pdf"
    $htmlBytes = [Text.Encoding]::UTF8.GetBytes("<html><body><h1>Teste LOCK7 Seguro</h1></body></html>")
    $pdfBytes  = [Text.Encoding]::ASCII.GetBytes("%PDF-1.4`n1 0 obj`n<< /Type /Catalog >>`nendobj`n%%EOF")
    [IO.File]::WriteAllBytes($html, $htmlBytes)
    [IO.File]::WriteAllBytes($pdf, $pdfBytes)

    $masterNfc = "caf" + [char]0x00E9 + "Master2026!"
    $masterNfd = "cafe" + [char]0x0301 + "Master2026!"

    $fp1 = ""; $rk1 = ""; $fp2 = ""; $rk2 = ""
    [CadeadoChave.CryptoLock]::EncriptarArquivo($html, "$html.locked", $masterNfc, $false, [ref]$fp1, [ref]$rk1)
    [CadeadoChave.CryptoLock]::EncriptarArquivo($html, "$html.2.locked", $masterNfc, $false, [ref]$fp2, [ref]$rk2)
    Assert ($rk1 -ne $rk2) "Senhas de leitura devem ser aleatorias e independentes."

    # 2. Normalizacao Unicode NFC vs NFD + Fingerprint identico em Master e Leitura
    $ext = ""; $fpRead = ""; $fpMaster = ""
    $plainRead = [CadeadoChave.CryptoLock]::DescriptarParaMemoria("$html.locked", $rk1, $false, [ref]$ext, [ref]$fpRead)
    Assert ([Linq.Enumerable]::SequenceEqual($plainRead, $htmlBytes)) "Roundtrip leitura HTML falhou."
    Assert ($fpRead -eq $fp1) "Fingerprint na leitura deve coincidir com o do Cadeado ($fpRead != $fp1)."

    $outHtml = Join-Path $tdir "restaurado.html"
    [CadeadoChave.CryptoLock]::DescriptarParaArquivo("$html.locked", $outHtml, $masterNfd, $true, $false, [ref]$ext, [ref]$fpMaster)
    Assert ([Linq.Enumerable]::SequenceEqual([IO.File]::ReadAllBytes($outHtml), $htmlBytes)) "Normalizacao NFC/NFD falhou."
    Assert ($fpMaster -eq $fp1) "Fingerprint com Master Key deve coincidir com o do Cadeado."

    # 3. Recusa de sobrescrita sem --force
    $overwriteBlocked = $false
    try { [CadeadoChave.CryptoLock]::EncriptarArquivo($html, "$html.locked", $masterNfc, $false, [ref]$fp2, [ref]$rk2) } catch [IO.IOException] { $overwriteBlocked = $true }
    Assert $overwriteBlocked "EncriptarArquivo sobrescreveu destino existente sem overwrite=true."

    $unlockOverwriteBlocked = $false
    try { [CadeadoChave.CryptoLock]::DescriptarParaArquivo("$html.locked", $outHtml, $masterNfc, $true, $false, [ref]$ext, [ref]$fpMaster) } catch [IO.IOException] { $unlockOverwriteBlocked = $true }
    Assert $unlockOverwriteBlocked "DescriptarParaArquivo sobrescreveu destino existente sem overwrite=true."

    # 4. Parser rapido ANTES do KDF: truncado, path traversal na extensao, cipherLen negativo
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $badTrunc = Join-Path $tdir "trunc.locked"
    [IO.File]::WriteAllBytes($badTrunc, [Text.Encoding]::ASCII.GetBytes("LOCK7curto"))
    $truncRejected = $false
    try { [CadeadoChave.CryptoLock]::DescriptarParaMemoria($badTrunc, $masterNfc, $true, [ref]$ext, [ref]$fpMaster) | Out-Null } catch [IO.InvalidDataException] { $truncRejected = $true }
    Assert $truncRejected "Arquivo truncado nao rejeitado."

    # Path traversal na extensao
    $trav = [IO.File]::ReadAllBytes("$html.locked")
    $badExt = [Text.Encoding]::UTF8.GetBytes("\..\x.exe")
    $badTrav = New-Object byte[] ($trav.Length + ($badExt.Length - 5))
    [Array]::Copy($trav, 0, $badTrav, 0, 5)
    $badTrav[5] = [byte]$badExt.Length
    [Array]::Copy($badExt, 0, $badTrav, 6, $badExt.Length)
    [Array]::Copy($trav, 11, $badTrav, 6 + $badExt.Length, $trav.Length - 11)
    $badTravPath = Join-Path $tdir "trav.locked"
    [IO.File]::WriteAllBytes($badTravPath, $badTrav)
    $travRejected = $false
    try { [CadeadoChave.CryptoLock]::LerExtensaoValidada($badTravPath) | Out-Null } catch [IO.InvalidDataException] { $travRejected = $true }
    Assert $travRejected "Path traversal na extensao nao rejeitado."
    $sw.Stop()
    Assert ($sw.ElapsedMilliseconds -lt 500) "Validacao do parser demorou demais ($($sw.ElapsedMilliseconds)ms) - KDF pode ter rodado antes!"

    # 5. Erro unificado entre senha errada e HMAC adulterado
    $errWrong = ""; $errTamper = ""
    try { [CadeadoChave.CryptoLock]::DescriptarParaMemoria("$html.locked", "SenhaErradaQualquer123", $true, [ref]$ext, [ref]$fpMaster) | Out-Null } catch { $errWrong = $_.Exception.Message }
    $tampBytes = [IO.File]::ReadAllBytes("$html.locked")
    $tampBytes[$tampBytes.Length - 1] = $tampBytes[$tampBytes.Length - 1] -bxor 0x01
    $tampPath = Join-Path $tdir "tampered.locked"
    [IO.File]::WriteAllBytes($tampPath, $tampBytes)
    try { [CadeadoChave.CryptoLock]::DescriptarParaMemoria($tampPath, $masterNfc, $true, [ref]$ext, [ref]$fpMaster) | Out-Null } catch { $errTamper = $_.Exception.Message }
    Assert ($errWrong -eq $errTamper -and $errWrong -ne "") "Mensagens de erro divergiram: '$errWrong' vs '$errTamper'."

    # 6. Servidor HTTP local: preconnect ocioso + Range (206) + header gigante (431) + limite (410)
    $srvData = [Text.Encoding]::ASCII.GetBytes("0123456789ABCDEFGHIJ")
    $srvType = [AppDomain]::CurrentDomain.GetAssemblies() | ForEach-Object { $_.GetType("CadeadoChave.LocalMemoryServer") } | Where-Object { $_ -ne $null } | Select-Object -First 1
    $srv = [Activator]::CreateInstance($srvType, @($srvData, "application/pdf", 2))
    try {
        $srv.Start()
        $uri = [Uri]$srv.Url
        # Abre conexao ociosa (simula preconnect do Chrome)
        $idle = New-Object Net.Sockets.TcpClient("127.0.0.1", $srv.Port)

        # Enquanto ociosa esta aberta, faz request com Range: bytes=0-9
        $c1 = New-Object Net.Sockets.TcpClient("127.0.0.1", $srv.Port)
        $s1 = $c1.GetStream()
        $req1 = [Text.Encoding]::ASCII.GetBytes("GET $($uri.AbsolutePath) HTTP/1.1`r`nHost: 127.0.0.1`r`nRange: bytes=0-9`r`n`r`n")
        $s1.Write($req1, 0, $req1.Length)
        $resp1 = (New-Object IO.StreamReader($s1, [Text.Encoding]::ASCII)).ReadToEnd()
        $c1.Close()
        Assert ($resp1.StartsWith("HTTP/1.1 206 Partial Content") -and $resp1.EndsWith("0123456789")) "Range 206 falhou sob preconnect ocioso: $resp1"

        # Header gigante -> 431
        $c2 = New-Object Net.Sockets.TcpClient("127.0.0.1", $srv.Port)
        $s2 = $c2.GetStream()
        $big = "X-Big: " + ("A" * 2500)
        $req2 = [Text.Encoding]::ASCII.GetBytes("GET $($uri.AbsolutePath) HTTP/1.1`r`n$big`r`n`r`n")
        $s2.Write($req2, 0, $req2.Length)
        $resp2 = (New-Object IO.StreamReader($s2, [Text.Encoding]::ASCII)).ReadToEnd()
        $c2.Close()
        Assert ($resp2.StartsWith("HTTP/1.1 431")) "Header gigante deveria retornar 431: $resp2"

        # Consome 2a req valida (200) e verifica 3a -> 410 Gone
        foreach ($expected in @("HTTP/1.1 200 OK", "HTTP/1.1 410 Gone")) {
            $cx = New-Object Net.Sockets.TcpClient("127.0.0.1", $srv.Port)
            $sx = $cx.GetStream()
            $rx = [Text.Encoding]::ASCII.GetBytes("GET $($uri.AbsolutePath) HTTP/1.1`r`nHost: 127.0.0.1`r`n`r`n")
            $sx.Write($rx, 0, $rx.Length)
            $respx = (New-Object IO.StreamReader($sx, [Text.Encoding]::ASCII)).ReadToEnd()
            $cx.Close()
            Assert ($respx.StartsWith($expected)) "Esperava '$expected', veio: $respx"
        }
        $idle.Close()
    } finally {
        $srv.Dispose()
    }

    # 7. Teste CLI real com stdin redirecionado: senha curta rejeitada + roundtrip PDF via .exe
    $weakOut = ("curta`ncurta" | & $cadeadoExe $pdf 2>&1) -join "`n"
    Assert ($LASTEXITCODE -ne 0 -and $weakOut -match "pelo menos 12") "Cadeado.exe deveria rejeitar Master Key < 12 chars. Saida: $weakOut"

    $encOut = ("MasterCliForte#2026`nMasterCliForte#2026" | & $cadeadoExe $pdf 2>&1) -join "`n"
    Assert ($LASTEXITCODE -eq 0 -and (Test-Path "$pdf.locked")) "Cadeado.exe CLI falhou: $encOut"
    Assert (Test-Path $pdf) "Cadeado.exe deveria manter original por padrao."

    Remove-Item $pdf -Force
    $decOut = ("MasterCliForte#2026" | & $chaveExe --unlock "$pdf.locked" 2>&1) -join "`n"
    Assert ($LASTEXITCODE -eq 0 -and (Test-Path $pdf)) "Chave.exe --unlock CLI falhou: $decOut"
    Assert ([Linq.Enumerable]::SequenceEqual([IO.File]::ReadAllBytes($pdf), $pdfBytes)) "Bytes restaurados pelo Chave.exe nao conferem."

    Write-Output "TODOS OS 7 BLOCOS DE TESTES PASSARAM! (Par: $pairId)"
} finally {
    Remove-Item $tdir -Recurse -Force -ErrorAction SilentlyContinue
}
