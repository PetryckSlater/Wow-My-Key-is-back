using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace CadeadoChave
{
    internal sealed class LocalMemoryServer : IDisposable
    {
        private readonly byte[] _data;
        private readonly string _mime;
        private readonly string _token;
        private readonly int _maxRequests;
        private readonly TcpListener _listener;
        private volatile bool _running;
        private int _servedCount;
        private Thread _acceptThread;

        public int Port { get; private set; }
        public string Url { get { return "http://127.0.0.1:" + Port + "/" + _token; } }

        public LocalMemoryServer(byte[] data, string mime, int maxRequests)
        {
            _data = data;
            _mime = mime;
            _token = Guid.NewGuid().ToString("N");
            _maxRequests = maxRequests;
            _listener = new TcpListener(IPAddress.Loopback, 0);
        }

        public void Start()
        {
            _running = true;
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _acceptThread = new Thread(AcceptLoop) { IsBackground = true };
            _acceptThread.Start();
        }

        private void AcceptLoop()
        {
            while (_running)
            {
                try
                {
                    var client = _listener.AcceptTcpClient();
                    ThreadPool.QueueUserWorkItem(_ => HandleClient(client));
                }
                catch { if (!_running) break; }
            }
        }

        private void HandleClient(TcpClient client)
        {
            using (client)
            {
                try
                {
                    client.ReceiveTimeout = 3000;
                    client.SendTimeout = 5000;
                    using (var stream = client.GetStream())
                    using (var reader = new StreamReader(stream, Encoding.ASCII, false, 1024, true))
                    {
                        string reqLine = ReadBoundedLine(reader, 2048);
                        if (string.IsNullOrEmpty(reqLine)) return;
                        if (reqLine.Length > 2048) { WriteStatus(stream, "431 Request Header Fields Too Large"); return; }

                        string rangeHeader = null;
                        int totalHeaderBytes = reqLine.Length;
                        for (int lines = 0; lines < 64; lines++)
                        {
                            string line = ReadBoundedLine(reader, 2048);
                            if (line == null) return;
                            if (line.Length == 0) break;
                            totalHeaderBytes += line.Length;
                            if (line.Length > 2048 || totalHeaderBytes > 8192)
                            {
                                WriteStatus(stream, "431 Request Header Fields Too Large");
                                return;
                            }
                            if (line.StartsWith("Range:", StringComparison.OrdinalIgnoreCase))
                                rangeHeader = line.Substring(6).Trim();
                            if (lines == 63)
                            {
                                WriteStatus(stream, "431 Request Header Fields Too Large");
                                return;
                            }
                        }

                        if (!reqLine.StartsWith("GET /" + _token + " ", StringComparison.Ordinal))
                        {
                            WriteStatus(stream, "404 Not Found");
                            return;
                        }

                        if (Interlocked.Increment(ref _servedCount) > _maxRequests)
                        {
                            WriteStatus(stream, "410 Gone");
                            return;
                        }

                        int start = 0;
                        int end = _data.Length - 1;
                        bool isRange = false;
                        if (!string.IsNullOrEmpty(rangeHeader) && rangeHeader.StartsWith("bytes=", StringComparison.OrdinalIgnoreCase))
                        {
                            string spec = rangeHeader.Substring(6).Split(',')[0].Trim();
                            string[] parts = spec.Split('-');
                            if (parts.Length == 2)
                            {
                                int s;
                                if (int.TryParse(parts[0], out s) && s >= 0 && s < _data.Length)
                                {
                                    start = s;
                                    int e;
                                    if (!string.IsNullOrEmpty(parts[1]) && int.TryParse(parts[1], out e))
                                        end = Math.Min(e, _data.Length - 1);
                                    if (end >= start) isRange = true;
                                }
                            }
                        }

                        int len = _data.Length == 0 ? 0 : (end - start + 1);
                        var sb = new StringBuilder();
                        sb.Append(isRange ? "HTTP/1.1 206 Partial Content\r\n" : "HTTP/1.1 200 OK\r\n");
                        sb.Append("Content-Type: ").Append(_mime).Append("\r\n");
                        sb.Append("Accept-Ranges: bytes\r\n");
                        if (isRange)
                            sb.Append("Content-Range: bytes ").Append(start).Append('-').Append(end).Append('/').Append(_data.Length).Append("\r\n");
                        sb.Append("Content-Length: ").Append(len).Append("\r\n");
                        sb.Append("Cache-Control: no-store, no-cache, must-revalidate, max-age=0\r\n");
                        sb.Append("Pragma: no-cache\r\n");
                        sb.Append("Connection: close\r\n\r\n");

                        byte[] hBytes = Encoding.ASCII.GetBytes(sb.ToString());
                        stream.Write(hBytes, 0, hBytes.Length);
                        if (len > 0) stream.Write(_data, start, len);
                    }
                }
                catch { }
            }
        }

        private static string ReadBoundedLine(StreamReader reader, int maxChars)
        {
            var sb = new StringBuilder();
            while (true)
            {
                int ch = reader.Read();
                if (ch == -1) return sb.Length == 0 ? null : sb.ToString();
                if (ch == '\n') break;
                if (ch != '\r')
                {
                    if (sb.Length >= maxChars) return new string('x', maxChars + 1);
                    sb.Append((char)ch);
                }
            }
            return sb.ToString();
        }

        private static void WriteStatus(Stream stream, string status)
        {
            byte[] b = Encoding.ASCII.GetBytes("HTTP/1.1 " + status + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            stream.Write(b, 0, b.Length);
        }

        public void Dispose()
        {
            _running = false;
            try { _listener.Stop(); } catch { }
            Array.Clear(_data, 0, _data.Length);
        }
    }

    internal class Chave
    {
        static int Main(string[] args)
        {
            Console.Title = "CHAVE [" + AppSecret.PairId + "]";
            try
            {
                bool unlockMode = args.Contains("--unlock");
                bool force = args.Contains("--force");
                string path = args.FirstOrDefault(a => !a.StartsWith("--"));
                if (string.IsNullOrWhiteSpace(path))
                {
                    Console.Write("Caminho do arquivo .locked: ");
                    path = Console.ReadLine();
                }

                path = (path ?? "").Trim().Trim('"');
                if (!File.Exists(path))
                {
                    Console.WriteLine("Arquivo nao encontrado: " + path);
                    return 1;
                }

                string ext = CryptoLock.LerExtensaoValidada(path);

                if (!unlockMode)
                {
                    Console.WriteLine("[1] Ler no navegador (HTML/PDF direto da RAM, sem arquivo em %TEMP%)");
                    Console.WriteLine("[2] Descriptografar para disco (exige Master Key)");
                    Console.Write("Escolha (1/2): ");
                    string op = (Console.ReadLine() ?? "").Trim();
                    unlockMode = (op == "2");
                }

                if (!unlockMode && !IsBrowserViewable(ext))
                {
                    Console.WriteLine("Modo leitura suporta apenas .html/.htm/.pdf (tipo detectado: " + ext + "). Use --unlock.");
                    return 1;
                }

                string segredo = CryptoLock.LerSegredoOculto(unlockMode
                    ? "Digite a Master Key: "
                    : "Digite a Senha de Leitura (ou Master Key): ");

                string outExt, fingerprint;
                if (unlockMode)
                {
                    string outPath = path.EndsWith(".locked", StringComparison.OrdinalIgnoreCase)
                        ? path.Substring(0, path.Length - 7)
                        : path + ".unlocked" + ext;

                    CryptoLock.DescriptarParaArquivo(path, outPath, segredo, true, force, out outExt, out fingerprint);
                    Console.WriteLine("Fingerprint do arquivo: " + fingerprint);
                    Console.WriteLine("Arquivo descriptografado definitivamente: " + outPath);
                    return 0;
                }

                byte[] plain = CryptoLock.DescriptarParaMemoria(path, segredo, false, out outExt, out fingerprint);
                Console.WriteLine("Fingerprint do arquivo: " + fingerprint);

                string mime = outExt.Equals(".pdf", StringComparison.OrdinalIgnoreCase)
                    ? "application/pdf"
                    : "text/html; charset=utf-8";

                var stopSignal = new ManualResetEventSlim(false);
                Console.CancelKeyPress += (s, e) => { e.Cancel = true; stopSignal.Set(); };

                using (var server = new LocalMemoryServer(plain, mime, 32))
                {
                    server.Start();
                    Process.Start(new ProcessStartInfo(server.Url) { UseShellExecute = true });
                    Console.WriteLine("Servidor local ativo (sem arquivo temporario gravado pelo chave.exe; o navegador pode manter historico/buffers proprios).");
                    Console.WriteLine("Pressione ENTER ou Ctrl+C ao terminar a leitura para encerrar...");

                    var inputThread = new Thread(() =>
                    {
                        try { Console.ReadLine(); } catch { }
                        stopSignal.Set();
                    }) { IsBackground = true };
                    inputThread.Start();

                    stopSignal.Wait();
                }

                Console.WriteLine("Servidor encerrado e buffer principal zerado.");
                return 0;
            }
            catch (Exception ex)
            {
                Console.WriteLine("Erro: " + ex.Message);
                return 1;
            }
        }

        private static bool IsBrowserViewable(string ext)
        {
            return ext.Equals(".pdf", StringComparison.OrdinalIgnoreCase)
                || ext.Equals(".html", StringComparison.OrdinalIgnoreCase)
                || ext.Equals(".htm", StringComparison.OrdinalIgnoreCase);
        }
    }
}
