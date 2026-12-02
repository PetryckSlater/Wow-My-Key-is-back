using System;
using System.IO;
using System.Linq;

namespace CadeadoChave
{
    internal class Cadeado
    {
        private const int MinMasterKeyLength = 12;

        static int Main(string[] args)
        {
            Console.Title = "CADEADO [" + AppSecret.PairId + "]";
            try
            {
                bool force = args.Contains("--force");
                bool deleteOriginal = args.Contains("--delete-original");
                string path = args.FirstOrDefault(a => !a.StartsWith("--"));
                if (string.IsNullOrWhiteSpace(path))
                {
                    Console.Write("Caminho do arquivo (.html / .pdf): ");
                    path = Console.ReadLine();
                }

                path = (path ?? "").Trim().Trim('"');
                if (!File.Exists(path))
                {
                    Console.WriteLine("Arquivo nao encontrado: " + path);
                    return 1;
                }

                string outputPath = path + ".locked";
                if (!force && File.Exists(outputPath))
                {
                    Console.WriteLine("Destino ja existe (use --force para sobrescrever): " + outputPath);
                    return 1;
                }

                string masterKey = CryptoLock.NormalizarSegredo(CryptoLock.LerSegredoOculto("Defina a Master Key (minimo 12 caracteres): "));
                if (masterKey.Length < MinMasterKeyLength)
                {
                    Console.WriteLine("Master Key muito curta. Use pelo menos " + MinMasterKeyLength + " caracteres.");
                    return 1;
                }

                string confirm = CryptoLock.NormalizarSegredo(CryptoLock.LerSegredoOculto("Confirme a Master Key: "));
                if (masterKey != confirm)
                {
                    Console.WriteLine("Master Keys nao conferem.");
                    return 1;
                }

                string fingerprint, senhaLeitura;
                CryptoLock.EncriptarArquivo(path, outputPath, masterKey, force, out fingerprint, out senhaLeitura);

                Console.WriteLine();
                Console.WriteLine("Arquivo trancado com sucesso: " + outputPath);
                Console.WriteLine("Fingerprint do arquivo  : " + fingerprint);
                Console.WriteLine("Senha de leitura (192b) : " + senhaLeitura);
                Console.WriteLine("Aviso: a senha de leitura nao expira sem reencriptar o arquivo.");
                Console.WriteLine("Guarde a Master Key para desencriptar no modo --unlock.");

                if (deleteOriginal)
                {
                    try
                    {
                        File.Delete(path);
                        Console.WriteLine("Original removido (aviso: SSD/NTFS/shadow copies/nuvem podem reter copias antigas).");
                    }
                    catch (Exception delEx)
                    {
                        Console.WriteLine("Aviso: o .locked foi gravado, mas nao foi possivel remover o original: " + delEx.Message);
                    }
                }
                else
                {
                    Console.WriteLine("Original mantido (passe --delete-original se quiser remove-lo automaticamente).");
                }
                return 0;
            }
            catch (Exception ex)
            {
                Console.WriteLine("Erro: " + ex.Message);
                return 1;
            }
            finally
            {
                if (Environment.UserInteractive && !Console.IsInputRedirected)
                {
                    Console.WriteLine("\nPressione ENTER para sair...");
                    Console.ReadLine();
                }
            }
        }
    }
}
