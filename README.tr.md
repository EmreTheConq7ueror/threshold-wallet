# threshold-wallet

**Kripto cüzdan anahtar koruması için Shamir Secret Sharing + eşik imzalar (FROST Ed25519 / BLS12-381).**

[English README](README.md)

Tek bir yerde duran cüzdan anahtarı tek hata noktasıdır: kaybedersen para gider, sızarsa çalınır.
Bu proje o tek noktayı iki tamamlayıcı yolla ortadan kaldırır:

| | Shamir yedekleme | Eşik imzalama |
|---|---|---|
| Amaç | Elindeki anahtarı **kurtarılabilir** kılmak | Anahtarı hiç birleştirmeden **kullanmak** |
| Modül | `thresholdwallet.shamir` | `thresholdwallet.frost`, `thresholdwallet.bls` |
| Nasıl | Herhangi bir sırrı (seed, entropi) `n` paya böl; herhangi `t` pay geri kurar | `t`-of-`n` katılımcı birlikte tek bir normal imza üretir |
| Anahtar tek yerde birleşir mi? | Evet, kurtarma anında | **Asla**, imza sırasında bile |

> ⚠️ **Durum: eğitim amaçlı / denetimden geçmemiş.** Saf Python, sabit-zamanlı değil, bağımsız denetim yok.
> Gerçek para koymadan önce İngilizce README'deki *Security model & limitations* bölümünü okuyun.

## Özellikler

- **GF(2^8) üzerinde Shamir**: rastgele bayt dizileri için; bütünlük etiketi sayesinde yanlış / karışık / değiştirilmiş paylar çöp döndürmek yerine hata verir. Kopyalaması kolay, sağlama toplamlı pay metinleri (`tws1-…`).
- **FROST(Ed25519, SHA-512), [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591)**: iki turlu eşik Schnorr imzası. Sonuç, olağan 32 baytlık açık anahtar altında **standart bir Ed25519 imzasıdır**; zincir/cüzdan tarafında değişiklik gerekmez.
  - **Feldman VSS** taahhütleriyle güvenilir dağıtıcılı (trusted dealer) anahtar üretimi.
  - **Mevcut bir Ed25519 cüzdan anahtarını içe aktarma** (adres değişmez).
  - **Dağıtıcısız DKG**: tam anahtar hiçbir yerde oluşmaz.
  - Pay bazlı doğrulama: hileli imzacı **ismen tespit edilir**.
  - Tek kullanımlık nonce'lar kodda ve diskte zorunlu kılınır.
- **Eşik BLS12-381** (Ethereum konsensüsünün kullandığı ciphersuite): etkileşimsiz kısmi imzalar; `t` dürüst imzacı kaldıkça bozuk kısmi imzaları atlayan sağlam birleştirme.
- **Diskte şifreli anahtar dosyaları**: scrypt + ChaCha20-Poly1305.
- Tüm akışı kapsayan **CLI (`tw`)** ve temiz bir Python API'si.

## Kurulum

```bash
git clone https://github.com/EmreTheConq7ueror/threshold-wallet && cd threshold-wallet
pip install -e ".[dev]"
pytest
```

Python ≥ 3.10 gerekir.

## Hızlı başlangıç

```python
from thresholdwallet import shamir, frost, ed25519

# 1) Seed'i 3-of-5 yedekle
shares = shamir.split(seed, threshold=3, shares=5)
assert shamir.combine([shares[4], shares[0], shares[2]]) == seed

# 2) Aynı anahtarı 2-of-3 FROST grubuna aktar: adres aynı kalır
key_shares, pkg = frost.trusted_dealer_keygen(2, 3, secret=frost.scalar_from_ed25519_seed(seed))
msg = b"transfer 10 SOL"
n1, c1 = frost.commit(key_shares[0]); n3, c3 = frost.commit(key_shares[2])      # tur 1
s1 = frost.sign(key_shares[0], n1, [c1, c3], msg)                                 # tur 2
s3 = frost.sign(key_shares[2], n3, [c1, c3], msg)
sig = frost.aggregate([c1, c3], msg, [s1, s3], pkg)
assert ed25519.verify(pkg.group_public_key, msg, sig)                             # düz Ed25519 imzası
```

CLI örnekleri ve ayrıntılar için İngilizce README'ye bakın. Çalışan bir örnek: [`examples/wallet_demo.py`](examples/wallet_demo.py).

## Güvenlik notları (özet)

- Bağımsız denetimden geçmedi; saf Python olduğu için **zamanlama yan kanallarına karşı korumasız**.
- Güvenilir dağıtıcı modunda kurulum anında tam anahtar tek makinede görülür: çevrimdışı makinede yapın ya da DKG kullanın.
- Ağ katmanı, işlem ayrıştırma veya politika motoru yoktur: imzacılar *neyi* imzaladıklarını bağımsız doğrulamalıdır.
- FROST nonce'ları asla tekrar kullanılmamalıdır; sanal makine anlık görüntüsü gibi durumlar bunu yine de riske atabilir.
- Pay yenileme (resharing) ve ROAST uygulanmadı.

## Lisans

MIT — bkz. [LICENSE](LICENSE).
