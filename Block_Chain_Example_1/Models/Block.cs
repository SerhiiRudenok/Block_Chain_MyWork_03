using System.ComponentModel.DataAnnotations;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Policy;
using System.Text;

namespace Block_Chain_Example_1.Models
{
    public class Block
    {
        [Key]
        public int Index { get; set; }
        public string Data { get; set; }
        public string PrevHash { get; set; }
        public string Hash { get; set; }
        public DateTime Timestamp { get; set; }

        public string Signature { get; set; }
        public string PublicKeyXml { get; private set; }

        // POW
        public int Nonce { get; set; }              // Число, яке використовується для пошуку валідного хешу
        public int Difficulty { get; set; }         // Визначає складність пошуку валідного хешу: кількість нулів на початку блоку
        public long MiningDurationMs { get; set; }  // Час, витрачений на майнінг блоку в мілісекундах


        public Block() { }  // Конструктор без параметрів
        public Block(int index, string data, string prevHash)
        {
            Index = index;
            Data = data;
            PrevHash = prevHash;
            Timestamp = DateTime.Now;
            Hash = ComputeHash();
        }

        public Block(int index, string data, string prevHash, DateTime timestamp, string hash)
        {
            Index = index;
            Data = data;
            PrevHash = prevHash;
            Timestamp = timestamp;
            Hash = hash;
        }

        public string ComputeHash(int nonce = 0)
        {
            if (Nonce < nonce) {
                Nonce = nonce;
            }
            var raw = Index + Data + PrevHash + Timestamp + Nonce + Difficulty;     // Комбіную всі властивості блоку в один рядок
            using (var sha = SHA256.Create())                                       // Використовую SHA256 для обчислення хешу
            {
                byte[] bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(raw));        // Обчислюю хеш у вигляді масиву байтів
                return BitConverter.ToString(bytes).Replace("-", "");               // Перетворюю байти в шістнадцятковий рядок без дефісів
            }
        }

        public void Sign(RSAParameters privateKey, string publicKey) // Підписати блок за допомогою приватного ключа
        {
            var rsa = RSA.Create();
            rsa.ImportParameters(privateKey);
            byte[] data = Encoding.UTF8.GetBytes(Hash);                                           // Підписую хеш блоку
            byte[] sig = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1); // Використовую SHA256 для хешування при підписі
            Signature = Convert.ToBase64String(sig);                                              // Підпис у форматі Base64
            PublicKeyXml = publicKey;
        }

        public bool Verify() // Перевірити підпис блоку за допомогою публічного ключа
        {
            if (string.IsNullOrWhiteSpace(Signature)) return false; // Якщо підпис відсутній, вважаю його недійсним
            try
            {
                var rsa = RSA.Create();                             // Створюю новий екземпляр RSA для перевірки підпису
                rsa.FromXmlString(PublicKeyXml);                   // Імпортую публічний ключ з XML
                byte[] data = Encoding.UTF8.GetBytes(Hash);         // Отримую байти хешу блоку
                byte[] sig = Convert.FromBase64String(Signature);   // Декодую підпис з Base64
                return rsa.VerifyData(data, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1); // Перевіряю підпис за допомогою SHA256
            }
            catch // Після редагування Signature, якщо виникає помилка під час перевірки - вважаю підпис недійсним
            {
                return false;
            }
        }

        public void Mine(int difficulty)                // Генерую хеш, до тих пір поки він не відповідатиме вимогам складності
        {
            Difficulty = difficulty;
            string target = new string('0', Difficulty); // Унікальна строка з необхідною кількістю нулів

            var sw = Stopwatch.StartNew();               // Вимірюю час майнінгу
            do
            {
                Nonce++;                                // Збільшую число Nonce для зміни хешу
                Hash = ComputeHash();                   // Обчислюю новий хеш з оновленим Nonce
            } while (!Hash.StartsWith(target, StringComparison.Ordinal)); // Перевіряю, чи починається хеш з необхідної кількості нулів

            sw.Stop();                                  // Зупиняю таймер
            MiningDurationMs = sw.ElapsedMilliseconds;  // Записую час майнінгу в мілісекундах
        }

        public bool HashValidProof()    // Перевіряю, чи відповідає хеш вимогам складності
        {
            string target = new string('0', Difficulty); // Унікальна строка з необхідною кількістю нулів
            return Hash == ComputeHash() && Hash.StartsWith(target, StringComparison.Ordinal); // Перевіряю відповідність хешу та вимогам складності
        }

        public async Task<(int nonce, string hash, long duration)> MineAsync(CancellationToken ct, IProgress<int>? progress = null)
        {
            int nonce = 0;
            string target = new string('0', Difficulty);
            var sw = Stopwatch.StartNew();

            string hash = "";
            bool found = false;

            await Task.Run(() =>
            {
                while (!ct.IsCancellationRequested)
                {
                    nonce++;

                    if (nonce % 1000 == 0)
                        progress?.Report(nonce);

                    var candidate = ComputeHash(nonce);

                    if (candidate.StartsWith(target, StringComparison.Ordinal))
                    {
                        hash = candidate;
                        found = true;
                        break;
                    }
                }
            }, ct);

            sw.Stop();

            if (!found)
                throw new OperationCanceledException("Майнінг було скасовано");

            return (nonce, hash, sw.ElapsedMilliseconds);
        }
    }
}

