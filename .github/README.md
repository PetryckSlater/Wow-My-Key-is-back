# Wow, My Key Is Back! (`LOCK7`)

Utilitário leve em C# (.NET Framework 4.7.2+, zero dependências externas) para criptografar arquivos em formato `.locked` com **AES-256-CBC + HMAC-SHA512 (Encrypt-then-MAC)** em streaming e abrir `.html`/`.pdf` no navegador via servidor HTTP local em memória.

## Visão geral

O projeto gera pares pareados de executáveis Windows (`cadeado_<ID>.exe` + `chave_<ID>.exe`) com uma chave física (`AppSecret.Key`, 512 bits) criada localmente no momento do build:

- **`src/CryptoLock.cs`** — motor criptográfico `LOCK7` (streaming 64 KB, PBKDF2-HMAC-SHA512 nativo com 600.000 iterações, envelopes independentes de Master Key e Senha de Leitura de 192 bits, validação estrita de cabeçalho antes do KDF).
- **`src/Cadeado.cs`** — CLI para encriptação com escrita atômica (`.tmp` + `Flush(true)` + rename), política mínima de 12 caracteres, normalização Unicode NFC e preservação do arquivo original por padrão.
- **`src/Chave.cs`** — CLI para descriptografia (`--unlock`) e leitura de `.html`/`.pdf` via servidor `TcpListener` concorrente em `127.0.0.1` com suporte a `Range` (`206`), limite de cabeçalho (`431`), limite de requisições (`410`) e encerramento imediato por `ENTER` ou `Ctrl+C`.
- **`forjar.ps1`** — gera `src/AppSecret.cs` (512 bits) + backup local em `secrets/AppSecret_<ID>.cs` (ambos ignorados pelo Git) e compila o par em `dist/`.
- **`testar.ps1`** — suíte automatizada de testes cobrindo roundtrip, normalização NFC/NFD, rejeição rápida de cabeçalhos malformados/path traversal, erro unificado, servidor HTTP concorrente e execução CLI.

## Requisitos

- Windows com .NET Framework 4.7.2+ (`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`)
- PowerShell

## Início rápido

```powershell
# 1. Gerar chave fisica local e compilar o par cadeado/chave em dist/
powershell -ExecutionPolicy Bypass -File .\forjar.ps1

# 2. Rodar a suite de testes
powershell -ExecutionPolicy Bypass -File .\testar.ps1

# 3. Trancar um arquivo (mantem o original; use --delete-original se quiser remove-lo)
.\dist\cadeado_<ID>.exe .\documento.pdf

# 4. Ler HTML/PDF no navegador sem gravar arquivo em %TEMP%
.\dist\chave_<ID>.exe .\documento.pdf.locked

# 5. Descriptografar definitivamente (exige Master Key)
.\dist\chave_<ID>.exe --unlock .\documento.pdf.locked
```

Para reconstruir um par a partir de um backup salvo em `secrets/`:
```powershell
powershell -ExecutionPolicy Bypass -File .\forjar.ps1 -SecretFile .\secrets\AppSecret_<ID>.cs
```

## Modelo de segurança e limites

- **Cifra e integridade**: AES-256-CBC + HMAC-SHA512 (Encrypt-then-MAC) e `Rfc2898DeriveBytes` (PBKDF2-HMAC-SHA512, 600k iterações) nativos do .NET.
- **Segredos fora do repositório**: `src/AppSecret.cs`, `secrets/`, `dist/` e arquivos `.locked` estão no `.gitignore` — cada máquina gera sua própria chave física ao rodar `forjar.ps1`.
- **Limites conhecidos**:
  - A separação entre Master Key e Senha de Leitura é conveniência de interface, **não DRM** (ambos os envelopes protegem as mesmas chaves do arquivo e a Senha de Leitura não expira sem reencriptar).
  - O `AppSecret.Key` protege contra roubo isolado do `.locked`, mas está embutido no `.exe` (não protege contra quem possui o `chave_<ID>.exe`).
  - No modo leitura, o `chave.exe` não cria arquivo em `%TEMP%`, mas o navegador pode reter histórico (com a URL/token) ou cache próprio.
  - `--delete-original` usa `File.Delete` e não garante apagamento físico em SSDs, NTFS com journaling, Shadow Copies ou pastas em nuvem.
