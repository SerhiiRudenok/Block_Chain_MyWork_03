using Block_Chain_Example_1.Hubs;
using Block_Chain_Example_1.Models;
using Block_Chain_Example_1.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using NuGet.Packaging.Signing;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;


namespace Block_Chain_Example_1.Controllers
{
    public class BlockChainController : Controller
    {
        private static CancellationTokenSource _miningCts;

        private static BlockChainService _blockChainService = new BlockChainService();

        // GET: BlockChainController


        public IActionResult Index()
        {
            ViewBag.Valid = _blockChainService.IsValid();                           // Перевірити валідність всього блокчейну
            ViewBag.FirstInvalidIndex = _blockChainService.GetFirstInvalidIndex();  // Отримати індекс першого невалідного блоку
            ViewBag.Difficulty = _blockChainService.Difficulty;                     // Поточна складність майнінгу
            ViewBag.HasMinedBlock = TempData["HasMinedBlock"] as bool? ?? false;    // Чи є збережені результати майнінгу для додавання блоку
            //TempData.Keep();                                                        // Зберегти TempData для наступного запиту
            return View(_blockChainService.Chain);
        }


        // Mining
        // Запуск майнінгу блоку асинхронно
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Mining(string data)
        {
            var hubContext = HttpContext.RequestServices.GetService<IHubContext<MiningHub>>();
            try
            {
                int difficulty = _blockChainService.Difficulty;
                _miningCts = new CancellationTokenSource();
                var token = _miningCts.Token;

                var prevBlock = _blockChainService.Chain.LastOrDefault();
                var prevHash = prevBlock?.Hash ?? "0";

                var block = new Block
                {
                    Index = _blockChainService.Chain.Count,
                    Data = data,
                    PrevHash = prevHash,
                    Timestamp = DateTime.Now,
                    Difficulty = difficulty
                };

                // Прогрес через SignalR
                var progress = new Progress<int>(nonce =>
                {
                    hubContext.Clients.All.SendAsync("ReceiveProgress", nonce);
                });

                // Майнінг з прогресом
                var (nonce, hash, duration) = await block.MineAsync(token, progress);

                block.Nonce = nonce;
                block.Hash = hash;
                block.MiningDurationMs = duration;

                TempData["Nonce"] = nonce.ToString();
                TempData["Data"] = data;
                TempData["Timestamp"] = block.Timestamp;
                TempData["Difficulty"] = difficulty.ToString();
                TempData["Hash"] = hash;
                TempData["MiningDurationMs"] = duration.ToString();
                TempData["HasMinedBlock"] = true;
                await hubContext.Clients.All.SendAsync("MiningCompleted");
            }
            catch (OperationCanceledException)
            {
                await hubContext.Clients.All.SendAsync("MiningCompleted");
            }

            return Ok();
        }


        // Зупинка майнінгу блоку
        [HttpPost]
        public IActionResult CancelMining()
        {
            _miningCts?.Cancel(); // встановлює ct.IsCancellationRequested = true
            TempData["HasMinedBlock"] = false;
            TempData.Clear();
            return RedirectToAction("Index");
        }


        // Add
        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult Add(string privateKeyBase)
        {
            try
            {
                // Перевірка: чи є збережені результати майнінгу
                if (TempData["Nonce"] == null || TempData["Difficulty"] == null || TempData["MiningDurationMs"] == null || TempData["Data"] == null)
                {
                    ViewBag.Error = "Спочатку потрібно виконати майнінг.";
                    return View("Index", _blockChainService.Chain);
                }

                // Отримую попередній блок
                var prevBlock = _blockChainService.Chain.LastOrDefault();
                var prevHash = prevBlock?.Hash ?? "0";

                // Відновлюю блок з усіма полями
                var newBlock = new Block
                {
                    Index = _blockChainService.Chain.Count,
                    Data = TempData["Data"].ToString(),
                    PrevHash = prevHash,
                    Hash = TempData["Hash"]?.ToString() ?? "",
                    Timestamp = DateTime.Parse(TempData["Timestamp"].ToString(), null, DateTimeStyles.RoundtripKind),
                    Difficulty = int.Parse(TempData["Difficulty"].ToString()),
                    Nonce = int.Parse(TempData["Nonce"].ToString()),
                    MiningDurationMs = long.Parse(TempData["MiningDurationMs"].ToString())
                };

                // Підписую блок
                if (string.IsNullOrWhiteSpace(privateKeyBase))
                {
                    ViewBag.Error = "Приватний ключ не надано.";
                    return View("Index", _blockChainService.Chain);
                }
                byte[] keyBytes = Convert.FromBase64String(privateKeyBase);
                var rsa = RSA.Create();
                rsa.ImportRSAPrivateKey(keyBytes, out _);
                var privateKey = rsa.ExportParameters(true);
                var publicKeyXml = rsa.ToXmlString(false);
                newBlock.Sign(privateKey, publicKeyXml);

                // Додаю блок до ланцюга
                _blockChainService.Chain.Add(newBlock);

                // Встановлюю перемикач успішного додавання блоку
                TempData["HasMinedBlock"] = false;

                return RedirectToAction("Index");
            }
            catch (Exception ex)
            {
                ViewBag.Error = "Помилка при додаванні блоку: " + ex.Message;
                return View("Index", _blockChainService.Chain);
            }
        }


        // GET: BlockChainController/Create
        public ActionResult Create()
        {
            return View();
        }

        // POST: BlockChainController/Create
        [HttpPost]
        [ValidateAntiForgeryToken]
        public ActionResult Create(IFormCollection collection)
        {
            try
            {
                return RedirectToAction(nameof(Index));
            }
            catch
            {
                return View();
            }
        }

        // GET: BlockChainController/Edit/5
        public ActionResult Edit(int id)
        {
            var block = _blockChainService.Chain.FirstOrDefault(b => b.Index == id);
            if (block == null)
                return NotFound();

            return View(block);
        }

        // POST: BlockChainController/Edit/5
        [HttpPost]
        [ValidateAntiForgeryToken]
        public ActionResult Edit(int id, Block_Chain_Example_1.Models.Block updatedBlock)
        {
            var block = _blockChainService.Chain.FirstOrDefault(b => b.Index == id);
            if (block == null)
                return NotFound();

            block.Data = updatedBlock.Data;
            block.Signature = updatedBlock.Signature; // оновити підпис
            block.Hash = updatedBlock.Hash;           // оновити хеш

            ViewBag.Valid = _blockChainService.IsValid();

            return RedirectToAction(nameof(Index));
        }

        // Пошук блоку за індексом або хешем
        [HttpGet]
        public IActionResult Search()
        {
            return View();
        }

        [HttpPost]
        public IActionResult Search(string query)
        {
            var block = _blockChainService.FindBlock(query);
            ViewBag.FoundBlock = block;
            ViewBag.IsPost = true;
            return View();
        }


        // Генерація нового приватного ключа RSA-ключа
        [HttpPost]
        public IActionResult GenerateKey()
        {
            // Генерація RSA-ключа
            using var rsa = RSA.Create(512);
            byte[] privateKeyBytes = rsa.ExportRSAPrivateKey();
            string base64Key = Convert.ToBase64String(privateKeyBytes);

            ViewBag.GeneratedKey = base64Key;
            ViewBag.Difficulty = _blockChainService.Difficulty; // коли генерується ключ потрібно зберегти складність майнінгу

            // Повернення на Index.cshtml
            return View("Index", _blockChainService.Chain);
        }

        [HttpPost]
        public IActionResult SetDifficulty(int difficulty) { 
            if(difficulty < 1) difficulty = 1;
            if(difficulty > 10) difficulty = 10;
            _blockChainService.Difficulty = difficulty;
            return RedirectToAction("Index");
        }

    }
}
