# LEARNING.md - SecretScan'den Ne Öğreneceksin?

Bu doküman projeyi bir ders notu gibi okuman için hazırlandı. Önce kavramları, sonra mimari kararları ve nedenlerini, ardından kodda nereye bakacağını, en sonda alıştırmaları ve mülakat sorularını bulacaksın.

## 1. Kavramlar

### Regex ile desen eşleme ve yanlış pozitif / yanlış negatif dengesi
Bir sızıntı türünün genellikle ayırt edici bir öneki ve sabit uzunluğu vardır (AWS anahtarları `AKIA` + 16 karakter). Kuralı ne kadar gevşek yazarsan o kadar çok **yanlış pozitif** (temiz kodu işaretleme) üretirsin. Ne kadar sıkı yazarsan gerçek sızıntıyı kaçırma (**yanlış negatif**) riski artar. `rules.go` içinde önek + sabit uzunluk + `\b` sınırı kullanarak sıkı tarafı seçtik. Kaçırılanları ikinci aşama (entropi) yakalamaya çalışır. Go'nun `regexp` paketi RE2 kullanır: geriye dönük referans yoktur ama **doğrusal zamanlı** çalışır, yani kötü niyetli girdiyle katastrofik geri izleme (ReDoS) mümkün değildir.

### Shannon entropisi
`H = -Σ p_i · log2(p_i)`. Bir dizedeki karakterlerin ne kadar "rastgele" dağıldığını bit/karakter olarak ölçer. `aaaa` için 0, `abcd` için 2, 32 farklı karakterden oluşan bir dize için 5 bittir. Rastgele üretilmiş bir token'ın entropisi yüksek, sıradan bir kelime veya değişken adının düşüktür. Dikkat: hex alfabesi sadece 16 sembol olduğu için entropisi en fazla 4 bittir. Bu yüzden `thresholdFor` hex dizeler için eşiği düşürür.

### Worker pool ve sınırlı eşzamanlılık
Her dosya için sınırsız goroutine açmak (on binlerce dosyada) açık dosya sayısını ve belleği patlatabilir. Bunun yerine sabit sayıda worker, bir `jobs` kanalından iş çeker, sonuçları bir `results` kanalına yazar. `sync.WaitGroup` worker'ların bittiğini bilir ve `results` kanalını kapatır. Ana goroutine sonuçları toplar.

### Güvenli dosya okuma ve ikili dosya tespiti
Dosyanın tamamını belleğe almak yerine `bufio.Scanner` ile satır satır okuruz. İlk 8000 baytta NUL (`\x00`) varsa dosya ikilidir (git de aynı sezgiyi kullanır). Okunan ilk bayt bloğunu kaybetmemek için `io.MultiReader` ile akışın başına geri ekleriz.

### Güvenli çıktı tasarımı
Bir güvenlik aracı sızıntının kendisi olmamalı. CI logları genelde geniş kitlece okunur. Bu yüzden `Finding` yapısı ham sırrı **hiç tutmaz**; `Mask` fonksiyonu bulma anında çağrılır. Sonradan maskelemeyi unutma ihtimali yapısal olarak yok edilmiştir.

### CLI tasarımı ve exit code sözleşmeleri
CI sistemleri başarıyı çıkış koduyla anlar. `0` temiz, `1` bulgu var, `2` araç hatası. Bulgu ile hatayı ayırmak önemlidir: aksi halde bozuk bir yapılandırma "temiz" gibi görünebilir.

### Go'da test yazımı
Table-driven testler, `t.Run` alt testleri, `t.TempDir()` ile otomatik temizlenen geçici dizinler, `testdata/` klasörü (Go araçları onu paket olarak derlemez) ve `Benchmark` fonksiyonları kullanıldı.

### DevSecOps bağlamı
Sızan bir anahtar git geçmişinde sonsuza dek kalır. Silmek yetmez, anahtarı **iptal edip yenilemek (rotate)** gerekir. Secret scanning bu yüzden "shift left" yaklaşımının parçasıdır: sızıntıyı commit/PR aşamasında yakalamak.

## 2. Mimari kararlar ve nedenleri

| Karar | Neden |
|-------|-------|
| `Finding` içinde sadece maskeli değer | Aracın kendisi sızıntı kaynağı olamaz |
| Önce kurallar, sonra entropi; kuralla açıklanan aralıklar entropiden hariç | Aynı sır için çift rapor ve gürültü olmaz |
| Token'da en az bir rakam şartı | Uzun ama sadece harften oluşan identifier'ları (`SomeVeryLongFunctionName`) eler |
| Worker pool + sıralı rapor | Hız kazanılır, ama çıktı goroutine sırasına bağlı kalmaz (CI'da diff'lenebilir) |
| `run(args, stdout, stderr) int` | `os.Exit` çağıran kod test edilemez; bu imza `main_test.go`'da test etmeyi mümkün kılar |
| Hatalı glob'u ignore dosyasında reddetmek | Yazım hatası sessizce korumayı kapatmasın |
| `context.Context` ile iptal | Ctrl+C geldiğinde walker ve kanallar temiz kapanır |
| Dosya boyutu sınırı + satır sınırı | Dev bundle/dump dosyaları belleği şişirmesin |
| Kilit dosyaları (`go.sum` vb.) atlanır | Hash dolu dosyalar yüzlerce yanlış pozitif üretir |
| Yalnızca standart kütüphane | Bağımlılık yok, tedarik zinciri riski yok, `go.sum` gerekmiyor |

## 3. Kodda nereye bakmalı?

- Kurallar: `internal/scanner/rules.go`
- Entropi formülü: `internal/scanner/entropy.go` (`ShannonEntropy`)
- İki aşamalı tespit ve maskeleme: `internal/scanner/scan.go` (`scanLine`, `entropyFindings`)
- Worker pool ve kanallar: `internal/scanner/walker.go` (`Scan`). Yarış (race) olmamasının neden doğru olduğunu anlatan yorumu oku.
- Dizin gezme ve atlama kuralları: `walkTree`
- İkili dosya tespiti: `binary.go` ve `scanFile` içindeki `io.MultiReader`
- Ignore mantığı: `internal/scanner/ignore.go`
- Exit code'lar ve bayraklar: `cmd/secretscan/main.go`
- Uçtan uca testler: `walker_test.go` (`testdata/`) ve `cmd/secretscan/main_test.go`

## 4. Alıştırmalar

1. **(Kolay)** `rules.go` dosyasına Stripe canlı anahtarı için (`sk_live_` + 24+ alfanümerik karakter) bir kural ekle. `rules_test.go` içindeki tabloya iki olumlu, iki olumsuz örnek yaz.
2. **(Kolay-Orta)** `-quiet` bayrağı ekle: metin çıktısında yalnızca bulguları yazsın, özet satırını yazmasın. `main_test.go`'ya test ekle.
3. **(Orta)** Base64 ve hex için ayrı eşik bayrakları (`-entropy-base64`, `-entropy-hex`) tasarla. `thresholdFor` fonksiyonunu ve testleri güncelle.
4. **(Orta-Zor)** Baseline özelliği: `-write-baseline file.json` mevcut bulguları (dosya + kural + maskeli değer özeti) kaydetsin; `-baseline file.json` ile sadece yeni bulgular raporlansın. Satır numarasına neden güvenmemen gerektiğini düşün.
5. **(Zor)** SARIF 2.1.0 çıktı biçimi ekle (`-format sarif`) ve GitHub Code Scanning'e yüklenebilir hale getir. Ayrıca `git diff --cached --name-only` ile sadece staged dosyaları tarayan bir mod tasarla.

## 5. Mülakat soruları

1. **Entropi neden tek başına yeterli değildir, kurallar neden yine de gerekir?** (İpucu: kısa tokenlar, düşük entropili ama gerçek parolalar, hex alfabesi, yanlış pozitif maliyeti.)
2. **Dosya başına bir goroutine yerine worker pool neden kullandık?** `results` kanalı kim tarafından, ne zaman kapatılıyor ve bunu yanlış yapsak ne olurdu (deadlock, goroutine sızıntısı)?
3. **Çıktıyı deterministik yapmak neden önemli ve nasıl sağladık?** Goroutine tamamlanma sırası neden güvenilir değildir?
4. **Aracın kendisi sızıntı kaynağı olmasın diye hangi tasarım kararlarını aldık?** Maskeleme neden `Finding` oluşturulurken yapılıyor, yazdırırken değil?
5. **Bir sır git geçmişine girdiyse sadece dosyadan silmek neden yetmez?** Tespit sonrası doğru müdahale adımları nelerdir ve bu aracı CI/pre-commit akışına nasıl yerleştirirsin?
