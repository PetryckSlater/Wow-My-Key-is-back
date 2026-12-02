using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace CadeadoChave
{
    public static class CryptoLock
    {
        private static readonly byte[] MagicV7 = Encoding.ASCII.GetBytes("LOCK7");
        private const int KdfIterations = 600000;
        private const int SaltLen = 32;
        private const int IvLen = 16;
        private const int FileKeysLen = 96; // 32 bytes AES-256 + 64 bytes HMAC-SHA512
        private const int EnvCipherLen = 112; // AES-CBC PKCS7 de 96 bytes = 112 bytes fixos
        private const int HmacLen = 64;
        private const int StreamBufLen = 65536;
        public const long MaxMemoryReadBytes = 256L * 1024 * 1024; // 256 MB

        public static bool IsSafeExtension(string ext)
        {
            if (string.IsNullOrEmpty(ext)) return true;
            if (ext.Length < 2 || ext.Length > 12 || ext[0] != '.') return false;
            for (int i = 1; i < ext.Length; i++)
            {
                char c = ext[i];
                bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
                if (!ok) return false;
            }
            return true;
        }

        public static string NormalizarSegredo(string segredo)
        {
            return (segredo ?? "").Normalize(NormalizationForm.FormC);
        }

        /// <summary>
        /// PBKDF2-HMAC-SHA512 nativo (.NET Rfc2898DeriveBytes) com 600k iteracoes + AppSecret.
        /// </summary>
        private static byte[] DerivarKek(string segredo, byte[] salt)
        {
            byte[] segBytes = Encoding.UTF8.GetBytes(NormalizarSegredo(segredo));
            byte[] kdfInput = Combine(segBytes, AppSecret.Key);
            try
            {
                using (var kdf = new Rfc2898DeriveBytes(kdfInput, salt, KdfIterations, HashAlgorithmName.SHA512))
                    return kdf.GetBytes(32);
            }
            finally
            {
                Array.Clear(segBytes, 0, segBytes.Length);
                Array.Clear(kdfInput, 0, kdfInput.Length);
            }
        }

        private static string GerarSenhaLeituraAleatoria()
        {
            byte[] raw = RandomBytes(24); // 192 bits reais do CSPRNG, independente do fingerprint
            try
            {
                return string.Format("KEY-{0:X2}{1:X2}{2:X2}{3:X2}-{4:X2}{5:X2}{6:X2}{7:X2}-{8:X2}{9:X2}{10:X2}{11:X2}-{12:X2}{13:X2}{14:X2}{15:X2}-{16:X2}{17:X2}{18:X2}{19:X2}-{20:X2}{21:X2}{22:X2}{23:X2}",
                    raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                    raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
                    raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23]);
            }
            finally
            {
                Array.Clear(raw, 0, raw.Length);
            }
        }

        private static string CalcularFingerprint(byte[] salt, byte[] masterEnv, byte[] readEnv)
        {
            using (var sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(Combine(salt, masterEnv, readEnv));
                return string.Format("{0:X2}{1:X2}-{2:X2}{3:X2}-{4:X2}{5:X2}-{6:X2}{7:X2}",
                    h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
            }
        }

        public static void EncriptarArquivo(string inputPath, string outputPath, string masterKey, bool overwrite, out string fingerprint, out string senhaLeitura)
        {
            if (!File.Exists(inputPath))
                throw new FileNotFoundException("Arquivo de entrada nao encontrado.", inputPath);
            if (!overwrite && File.Exists(outputPath))
                throw new IOException("Arquivo de destino ja existe (use --force para sobrescrever): " + outputPath);

            string ext = Path.GetExtension(inputPath) ?? "";
            if (!IsSafeExtension(ext))
                throw new InvalidOperationException("Extensao de arquivo invalida: " + ext);
            byte[] extBytes = Encoding.UTF8.GetBytes(ext);

            byte[] salt = RandomBytes(SaltLen);
            byte[] fileIv = RandomBytes(IvLen);
            byte[] fileKeys = RandomBytes(FileKeysLen);
            byte[] masterEnvIv = RandomBytes(IvLen);
            byte[] readEnvIv = RandomBytes(IvLen);
            byte[] masterKek = null;
            byte[] readKek = null;
            byte[] aesKey = null;
            byte[] hmacKey = null;
            string tmpPath = outputPath + ".tmp." + Guid.NewGuid().ToString("N");

            try
            {
                senhaLeitura = GerarSenhaLeituraAleatoria();
                masterKek = DerivarKek(masterKey, salt);
                readKek = DerivarKek(senhaLeitura, salt);

                byte[] masterEnv = AesEncryptBytes(fileKeys, masterKek, masterEnvIv);
                byte[] readEnv = AesEncryptBytes(fileKeys, readKek, readEnvIv);
                fingerprint = CalcularFingerprint(salt, masterEnv, readEnv);

                aesKey = Slice(fileKeys, 0, 32);
                hmacKey = Slice(fileKeys, 32, 64);

                long plainLen = new FileInfo(inputPath).Length;
                long expectedCipherLen = ((plainLen / 16) + 1) * 16;

                using (var hmac = new HMACSHA512(hmacKey))
                using (var outFs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    byte[] header = BuildHeader(extBytes, salt, fileIv, masterEnvIv, masterEnv, readEnvIv, readEnv, expectedCipherLen);
                    outFs.Write(header, 0, header.Length);
                    hmac.TransformBlock(header, 0, header.Length, null, 0);

                    using (var aes = Aes.Create())
                    {
                        aes.KeySize = 256;
                        aes.Mode = CipherMode.CBC;
                        aes.Padding = PaddingMode.PKCS7;
                        aes.Key = aesKey;
                        aes.IV = fileIv;

                        using (var tee = new HmacTeeStream(outFs, hmac))
                        using (var cs = new CryptoStream(tee, aes.CreateEncryptor(), CryptoStreamMode.Write))
                        using (var inFs = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                        {
                            byte[] buf = new byte[StreamBufLen];
                            try
                            {
                                int read;
                                while ((read = inFs.Read(buf, 0, buf.Length)) > 0)
                                    cs.Write(buf, 0, read);
                                cs.FlushFinalBlock();
                            }
                            finally { Array.Clear(buf, 0, buf.Length); }
                        }
                    }

                    hmac.TransformFinalBlock(new byte[0], 0, 0);
                    byte[] tag = hmac.Hash;
                    outFs.Write(tag, 0, tag.Length);
                    outFs.Flush(true);
                }

                if (overwrite && File.Exists(outputPath))
                    File.Delete(outputPath);
                File.Move(tmpPath, outputPath);
            }
            catch
            {
                try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
                throw;
            }
            finally
            {
                Zero(fileKeys); Zero(masterKek); Zero(readKek); Zero(aesKey); Zero(hmacKey);
            }
        }

        private sealed class LockedHeader
        {
            public string Extension;
            public byte[] Salt;
            public byte[] FileIv;
            public byte[] MasterEnvIv;
            public byte[] MasterEnv;
            public byte[] ReadEnvIv;
            public byte[] ReadEnv;
            public long CipherLen;
            public long CipherOffset;
            public string Fingerprint;
        }

        private static LockedHeader ParseAndValidateHeader(FileStream fs)
        {
            long totalLen = fs.Length;
            long minHeader = MagicV7.Length + 1 + SaltLen + IvLen + IvLen + EnvCipherLen + IvLen + EnvCipherLen + 8;
            if (totalLen < minHeader + 16 + HmacLen)
                throw new InvalidDataException("Arquivo invalido ou truncado.");

            using (var br = new BinaryReader(fs, Encoding.UTF8, true))
            {
                byte[] magic = br.ReadBytes(MagicV7.Length);
                if (!FixedTimeEquals(magic, MagicV7))
                    throw new InvalidDataException("Formato nao suportado (esperado LOCK7).");

                int extLen = br.ReadByte();
                if (extLen > 12)
                    throw new InvalidDataException("Cabecalho invalido (extensao).");

                string ext = Encoding.UTF8.GetString(br.ReadBytes(extLen));
                if (!IsSafeExtension(ext))
                    throw new InvalidDataException("Extensao insegura no cabecalho: " + ext);

                byte[] salt = br.ReadBytes(SaltLen);
                byte[] fileIv = br.ReadBytes(IvLen);
                byte[] masterEnvIv = br.ReadBytes(IvLen);
                byte[] masterEnv = br.ReadBytes(EnvCipherLen);
                byte[] readEnvIv = br.ReadBytes(IvLen);
                byte[] readEnv = br.ReadBytes(EnvCipherLen);
                long cipherLen = br.ReadInt64();
                long cipherOffset = fs.Position;

                if (cipherLen < 16 || (cipherLen % 16) != 0)
                    throw new InvalidDataException("Tamanho de bloco cifrado invalido.");
                if (cipherOffset + cipherLen + HmacLen != totalLen)
                    throw new InvalidDataException("Arquivo truncado ou com tamanho inconsistente.");

                return new LockedHeader
                {
                    Extension = ext,
                    Salt = salt,
                    FileIv = fileIv,
                    MasterEnvIv = masterEnvIv,
                    MasterEnv = masterEnv,
                    ReadEnvIv = readEnvIv,
                    ReadEnv = readEnv,
                    CipherLen = cipherLen,
                    CipherOffset = cipherOffset,
                    Fingerprint = CalcularFingerprint(salt, masterEnv, readEnv)
                };
            }
        }

        public static void DescriptarParaArquivo(string lockedPath, string outputPath, string segredo, bool exigirMasterKey, bool overwrite, out string extensaoOriginal, out string fingerprint)
        {
            if (!overwrite && File.Exists(outputPath))
                throw new IOException("Arquivo de destino ja existe (use --force para sobrescrever): " + outputPath);

            string tmpPath = outputPath + ".tmp." + Guid.NewGuid().ToString("N");
            try
            {
                using (var outFs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    DescriptarParaStream(lockedPath, outFs, segredo, exigirMasterKey, out extensaoOriginal, out fingerprint);
                    outFs.Flush(true);
                }

                if (overwrite && File.Exists(outputPath))
                    File.Delete(outputPath);
                File.Move(tmpPath, outputPath);
            }
            catch
            {
                try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
                throw;
            }
        }

        public static byte[] DescriptarParaMemoria(string lockedPath, string segredo, bool exigirMasterKey, out string extensaoOriginal, out string fingerprint)
        {
            long fileLen = new FileInfo(lockedPath).Length;
            if (fileLen > MaxMemoryReadBytes + 1024)
                throw new InvalidOperationException("Arquivo excede o limite de leitura em memoria (256 MB). Use --unlock.");

            using (var ms = new MemoryStream())
            {
                DescriptarParaStream(lockedPath, ms, segredo, exigirMasterKey, out extensaoOriginal, out fingerprint);
                return ms.ToArray();
            }
        }

        public static string LerExtensaoValidada(string lockedPath)
        {
            using (var fs = new FileStream(lockedPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                return ParseAndValidateHeader(fs).Extension;
        }

        private static void DescriptarParaStream(string lockedPath, Stream destino, string segredo, bool exigirMasterKey, out string extensaoOriginal, out string fingerprint)
        {
            const string erroUnificado = "Falha ao descriptografar: chave invalida ou arquivo corrompido.";
            byte[] kek = null;
            byte[] fileKeys = null;
            byte[] aesKey = null;
            byte[] hmacKey = null;

            using (var fs = new FileStream(lockedPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                // Valida todo o cabecalho e comprimentos ANTES do KDF caro
                LockedHeader hdr = ParseAndValidateHeader(fs);
                extensaoOriginal = hdr.Extension;
                fingerprint = hdr.Fingerprint;

                try
                {
                    kek = DerivarKek(segredo, hdr.Salt);
                    fileKeys = TryDecryptKeys(hdr.MasterEnv, kek, hdr.MasterEnvIv);
                    if (fileKeys == null && !exigirMasterKey)
                        fileKeys = TryDecryptKeys(hdr.ReadEnv, kek, hdr.ReadEnvIv);

                    if (fileKeys == null || fileKeys.Length != FileKeysLen)
                        throw new CryptographicException(erroUnificado);

                    aesKey = Slice(fileKeys, 0, 32);
                    hmacKey = Slice(fileKeys, 32, 64);

                    // 1. Verifica HMAC-SHA512 em streaming antes de decifrar qualquer byte
                    fs.Position = 0;
                    long payloadLen = hdr.CipherOffset + hdr.CipherLen;
                    byte[] computedTag;
                    using (var hmac = new HMACSHA512(hmacKey))
                    {
                        byte[] buf = new byte[StreamBufLen];
                        try
                        {
                            long remaining = payloadLen;
                            while (remaining > 0)
                            {
                                int toRead = (int)Math.Min(buf.Length, remaining);
                                int read = fs.Read(buf, 0, toRead);
                                if (read <= 0) throw new CryptographicException(erroUnificado);
                                hmac.TransformBlock(buf, 0, read, null, 0);
                                remaining -= read;
                            }
                            hmac.TransformFinalBlock(new byte[0], 0, 0);
                            computedTag = hmac.Hash;
                        }
                        finally { Array.Clear(buf, 0, buf.Length); }
                    }

                    byte[] fileTag = new byte[HmacLen];
                    if (fs.Read(fileTag, 0, HmacLen) != HmacLen || !FixedTimeEquals(computedTag, fileTag))
                        throw new CryptographicException(erroUnificado);

                    // 2. Decifra AES-256-CBC em streaming direto para o destino
                    fs.Position = hdr.CipherOffset;
                    using (var aes = Aes.Create())
                    {
                        aes.KeySize = 256;
                        aes.Mode = CipherMode.CBC;
                        aes.Padding = PaddingMode.PKCS7;
                        aes.Key = aesKey;
                        aes.IV = hdr.FileIv;

                        using (var cs = new CryptoStream(new NonClosingStream(destino), aes.CreateDecryptor(), CryptoStreamMode.Write))
                        {
                            byte[] buf = new byte[StreamBufLen];
                            try
                            {
                                long remaining = hdr.CipherLen;
                                while (remaining > 0)
                                {
                                    int toRead = (int)Math.Min(buf.Length, remaining);
                                    int read = fs.Read(buf, 0, toRead);
                                    if (read <= 0) throw new CryptographicException(erroUnificado);
                                    cs.Write(buf, 0, read);
                                    remaining -= read;
                                }
                                cs.FlushFinalBlock();
                            }
                            finally { Array.Clear(buf, 0, buf.Length); }
                        }
                    }
                }
                catch (CryptographicException)
                {
                    throw new CryptographicException(erroUnificado);
                }
                finally
                {
                    Zero(kek); Zero(fileKeys); Zero(aesKey); Zero(hmacKey);
                }
            }
        }

        private static byte[] BuildHeader(byte[] extBytes, byte[] salt, byte[] fileIv, byte[] masterEnvIv, byte[] masterEnv, byte[] readEnvIv, byte[] readEnv, long cipherLen)
        {
            using (var ms = new MemoryStream())
            using (var bw = new BinaryWriter(ms))
            {
                bw.Write(MagicV7);
                bw.Write((byte)extBytes.Length);
                bw.Write(extBytes);
                bw.Write(salt);
                bw.Write(fileIv);
                bw.Write(masterEnvIv);
                bw.Write(masterEnv);
                bw.Write(readEnvIv);
                bw.Write(readEnv);
                bw.Write(cipherLen);
                return ms.ToArray();
            }
        }

        private static byte[] TryDecryptKeys(byte[] env, byte[] key, byte[] iv)
        {
            try { return AesDecryptBytes(env, key, iv); }
            catch (CryptographicException) { return null; }
        }

        private static byte[] AesEncryptBytes(byte[] data, byte[] key, byte[] iv)
        {
            using (var aes = Aes.Create())
            {
                aes.KeySize = 256; aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7;
                aes.Key = key; aes.IV = iv;
                using (var ms = new MemoryStream())
                using (var cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
                {
                    cs.Write(data, 0, data.Length);
                    cs.FlushFinalBlock();
                    return ms.ToArray();
                }
            }
        }

        private static byte[] AesDecryptBytes(byte[] data, byte[] key, byte[] iv)
        {
            using (var aes = Aes.Create())
            {
                aes.KeySize = 256; aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7;
                aes.Key = key; aes.IV = iv;
                using (var ms = new MemoryStream())
                using (var cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Write))
                {
                    cs.Write(data, 0, data.Length);
                    cs.FlushFinalBlock();
                    return ms.ToArray();
                }
            }
        }

        private static byte[] RandomBytes(int count)
        {
            byte[] b = new byte[count];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(b);
            return b;
        }

        private static byte[] Combine(params byte[][] arrays)
        {
            int len = 0;
            foreach (var a in arrays) len += a.Length;
            byte[] res = new byte[len];
            int pos = 0;
            foreach (var a in arrays) { Buffer.BlockCopy(a, 0, res, pos, a.Length); pos += a.Length; }
            return res;
        }

        private static byte[] Slice(byte[] src, int offset, int count)
        {
            byte[] res = new byte[count];
            Buffer.BlockCopy(src, offset, res, 0, count);
            return res;
        }

        private static void Zero(byte[] b)
        {
            if (b != null) Array.Clear(b, 0, b.Length);
        }

        private static bool FixedTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }

        public static string LerSegredoOculto(string prompt)
        {
            if (Console.IsInputRedirected)
                return Console.ReadLine() ?? "";

            Console.Write(prompt);
            var sb = new StringBuilder();
            while (true)
            {
                var key = Console.ReadKey(true);
                if (key.Key == ConsoleKey.Enter) { Console.WriteLine(); break; }
                if (key.Key == ConsoleKey.Backspace && sb.Length > 0) { sb.Length--; continue; }
                if (!char.IsControl(key.KeyChar)) sb.Append(key.KeyChar);
            }
            return sb.ToString();
        }

        private sealed class HmacTeeStream : Stream
        {
            private readonly Stream _inner;
            private readonly HMACSHA512 _hmac;
            public HmacTeeStream(Stream inner, HMACSHA512 hmac) { _inner = inner; _hmac = hmac; }
            public override bool CanRead { get { return false; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return true; } }
            public override long Length { get { throw new NotSupportedException(); } }
            public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
            public override void Flush() { _inner.Flush(); }
            public override int Read(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void SetLength(long value) { throw new NotSupportedException(); }
            public override void Write(byte[] buffer, int offset, int count)
            {
                _inner.Write(buffer, offset, count);
                _hmac.TransformBlock(buffer, offset, count, null, 0);
            }
        }

        private sealed class NonClosingStream : Stream
        {
            private readonly Stream _inner;
            public NonClosingStream(Stream inner) { _inner = inner; }
            public override bool CanRead { get { return _inner.CanRead; } }
            public override bool CanSeek { get { return _inner.CanSeek; } }
            public override bool CanWrite { get { return _inner.CanWrite; } }
            public override long Length { get { return _inner.Length; } }
            public override long Position { get { return _inner.Position; } set { _inner.Position = value; } }
            public override void Flush() { _inner.Flush(); }
            public override int Read(byte[] buffer, int offset, int count) { return _inner.Read(buffer, offset, count); }
            public override long Seek(long offset, SeekOrigin origin) { return _inner.Seek(offset, origin); }
            public override void SetLength(long value) { _inner.SetLength(value); }
            public override void Write(byte[] buffer, int offset, int count) { _inner.Write(buffer, offset, count); }
        }
    }
}
