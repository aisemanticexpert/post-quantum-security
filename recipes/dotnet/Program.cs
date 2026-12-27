// ML-KEM and ML-DSA in .NET 10 or later.   dotnet run   (on Linux it needs OpenSSL 3.5 or later)
using System.Security.Cryptography;
using System.Text;

Console.WriteLine($"supported here: ML-KEM {MLKem.IsSupported}, ML-DSA {MLDsa.IsSupported}");
using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
using var forSender = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, kem.ExportEncapsulationKey());
forSender.Encapsulate(out byte[] ciphertext, out byte[] secret);
Console.WriteLine($"KEM   ciphertext {ciphertext.Length} bytes, same secret: {secret.SequenceEqual(kem.Decapsulate(ciphertext))}");

using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
byte[] msg = Encoding.UTF8.GetBytes("release 4.2.0"), release = Encoding.UTF8.GetBytes("release"), login = Encoding.UTF8.GetBytes("login");
byte[] sig = key.SignData(msg, release);
Console.WriteLine($"SIGN  signature {sig.Length} bytes, right purpose: {key.VerifyData(msg, sig, release)}, wrong purpose: {key.VerifyData(msg, sig, login)}");
